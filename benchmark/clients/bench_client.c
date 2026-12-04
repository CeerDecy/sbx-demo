/* Traffic client for benchmark/metrics-matrix.sh.
 *
 * Runs *inside* the sandbox (static binary copied into the bundle rootfs), so
 * every request is a real gVisor round trip while the ~40 ms `sbx run` startup
 * is paid once per batch instead of once per request.
 *
 *   bench_client rr   HOST PORT COUNT           per-request latency percentiles
 *   bench_client bulk HOST PORT MIB             one connection, read MIB MiB
 *   bench_client conc HOST PORT N HOLD_MS       N simultaneous connections
 *   bench_client udp  HOST PORT SIZE PPS MS     flood (PPS=0 -> as fast as possible)
 *
 * Every mode prints one JSON object on stdout. Build:
 *   gcc -O2 -static -pthread -o bench_client bench_client.c
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

static const char *REQ = "GET /tiny HTTP/1.0\r\n\r\n";

static double now_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec * 1000.0 + ts.tv_nsec / 1e6;
}

static int cmp_double(const void *a, const void *b) {
    double x = *(const double *)a, y = *(const double *)b;
    return (x > y) - (x < y);
}

static double pctl(double *v, long n, double p) {
    if (n <= 0) return 0;
    long k = (long)(p / 100.0 * (n - 1) + 0.5);
    if (k < 0) k = 0;
    if (k >= n) k = n - 1;
    return v[k];
}

/* 3 s connect cap: a dropped SYN would otherwise hold each attempt for the
 * kernel's retransmission schedule (~130 s), which stalls a whole batch. */
static int connect_to(const char *host, int port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    if (inet_pton(AF_INET, host, &sa.sin_addr) != 1) { close(fd); return -1; }

    int flags = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    int rc = connect(fd, (struct sockaddr *)&sa, sizeof sa);
    if (rc < 0 && errno == EINPROGRESS) {
        fd_set wf;
        struct timeval tv = {3, 0};
        FD_ZERO(&wf); FD_SET(fd, &wf);
        rc = select(fd + 1, NULL, &wf, NULL, &tv);
        if (rc <= 0) { close(fd); errno = ETIMEDOUT; return -1; }
        int err = 0; socklen_t len = sizeof err;
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &len) < 0 || err) {
            close(fd); errno = err ? err : EIO; return -1;
        }
    } else if (rc < 0) {
        close(fd); return -1;
    }
    fcntl(fd, F_SETFL, flags);
    return fd;
}

/* --- rr ------------------------------------------------------------- */
static int mode_rr(const char *host, int port, long count) {
    double *lat = malloc(sizeof(double) * (count ? count : 1));
    long n = 0, errors = 0;
    char buf[65536];
    double t0 = now_ms();
    for (long i = 0; i < count; i++) {
        double s = now_ms();
        int fd = connect_to(host, port);
        if (fd < 0) { errors++; continue; }
        if (send(fd, REQ, strlen(REQ), 0) < 0) { close(fd); errors++; continue; }
        long got = 0;
        ssize_t r;
        while ((r = recv(fd, buf, sizeof buf, 0)) > 0) got += r;
        close(fd);
        if (got <= 0) { errors++; continue; }
        lat[n++] = now_ms() - s;
    }
    double wall = now_ms() - t0;
    qsort(lat, n, sizeof(double), cmp_double);
    double sum = 0;
    for (long i = 0; i < n; i++) sum += lat[i];
    printf("{\"mode\":\"rr\",\"count\":%ld,\"errors\":%ld,", n, errors);
    if (n) {
        printf("\"min_ms\":%.3f,\"p50_ms\":%.3f,\"p90_ms\":%.3f,\"p99_ms\":%.3f,"
               "\"p999_ms\":%.3f,\"max_ms\":%.3f,\"avg_ms\":%.3f,",
               lat[0], pctl(lat, n, 50), pctl(lat, n, 90), pctl(lat, n, 99),
               pctl(lat, n, 99.9), lat[n - 1], sum / n);
    }
    printf("\"wall_s\":%.3f,\"req_per_sec\":%.1f}\n", wall / 1000.0,
           wall > 0 ? n * 1000.0 / wall : 0.0);
    free(lat);
    return 0;
}

/* --- bulk ----------------------------------------------------------- */
static int mode_bulk(const char *host, int port, double mib) {
    long want = (long)(mib * 1024 * 1024);
    double t0 = now_ms();
    int fd = connect_to(host, port);
    if (fd < 0) { printf("{\"mode\":\"bulk\",\"error\":\"connect\"}\n"); return 1; }
    long got = 0;
    char buf[1 << 16];
    while (got < want) {
        ssize_t r = recv(fd, buf, sizeof buf, 0);
        if (r <= 0) break;
        got += r;
    }
    close(fd);
    double dt = (now_ms() - t0) / 1000.0;
    printf("{\"mode\":\"bulk\",\"bytes\":%ld,\"elapsed_s\":%.4f,\"mbps\":%.1f}\n",
           got, dt, dt > 0 ? got * 8 / dt / 1e6 : 0.0);
    return 0;
}

/* --- conc ----------------------------------------------------------- */
struct conc_arg { const char *host; int port; long hold_ms; long *opened; long *failed;
                  pthread_mutex_t *mu; };

static void *conc_worker(void *p) {
    struct conc_arg *a = p;
    int fd = connect_to(a->host, a->port);
    pthread_mutex_lock(a->mu);
    if (fd >= 0) (*a->opened)++; else (*a->failed)++;
    pthread_mutex_unlock(a->mu);
    if (fd >= 0) {
        usleep(a->hold_ms * 1000);
        close(fd);
    }
    return NULL;
}

static int mode_conc(const char *host, int port, long n, long hold_ms) {
    pthread_t *th = calloc(n, sizeof *th);
    long opened = 0, failed = 0;
    pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    struct conc_arg arg = {host, port, hold_ms, &opened, &failed, &mu};
    double t0 = now_ms();
    for (long i = 0; i < n; i++)
        if (pthread_create(&th[i], NULL, conc_worker, &arg) != 0) { failed++; th[i] = 0; }
    double open_s = (now_ms() - t0) / 1000.0;
    for (long i = 0; i < n; i++) if (th[i]) pthread_join(th[i], NULL);
    printf("{\"mode\":\"conc\",\"requested\":%ld,\"opened\":%ld,\"failed\":%ld,"
           "\"open_s\":%.3f,\"hold_s\":%.3f}\n", n, opened, failed, open_s,
           hold_ms / 1000.0);
    free(th);
    return 0;
}

/* --- udp ------------------------------------------------------------ */
static int mode_udp(const char *host, int port, int size, double pps, long dur_ms) {
    int fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) { printf("{\"mode\":\"udp\",\"error\":\"socket\"}\n"); return 1; }
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_port = htons((uint16_t)port);
    inet_pton(AF_INET, host, &sa.sin_addr);
    /* --size is the on-wire frame size (64 / 512 / 1514), so the UDP payload
     * is frame minus 14 (Ethernet) + 20 (IPv4) + 8 (UDP). Anything larger than
     * the 1500-byte MTU would be fragmented, and the datapath only translates
     * the first fragment. */
    int payload_len = size > 42 ? size - 42 : 22;
    char *payload = malloc(payload_len);
    memset(payload, 'x', payload_len);

    double period_us = pps > 0 ? 1e6 / pps : 0;
    double next = now_ms();
    long sent = 0;
    double t0 = now_ms(), end = t0 + dur_ms;
    while (now_ms() < end) {
        if (period_us > 0) {
            next += period_us / 1000.0;
            double wait = next - now_ms();
            if (wait > 0) usleep((useconds_t)(wait * 1000));
        }
        if (sendto(fd, payload, payload_len, 0, (struct sockaddr *)&sa, sizeof sa) > 0) sent++;
    }
    double dt = (now_ms() - t0) / 1000.0;
    close(fd);
    printf("{\"mode\":\"udp\",\"size\":%d,\"payload\":%d,\"duration_s\":%.3f,\"sent\":%ld,"
           "\"pps\":%.1f,\"target_pps\":%.0f}\n", size, payload_len, dt, sent,
           dt > 0 ? sent / dt : 0.0, pps);
    free(payload);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 4) {
        fprintf(stderr, "usage: %s rr|bulk|conc|udp HOST PORT [args]\n", argv[0]);
        return 2;
    }
    const char *mode = argv[1], *host = argv[2];
    int port = atoi(argv[3]);
    if (!strcmp(mode, "rr")) return mode_rr(host, port, argc > 4 ? atol(argv[4]) : 1000);
    if (!strcmp(mode, "bulk")) return mode_bulk(host, port, argc > 4 ? atof(argv[4]) : 64);
    if (!strcmp(mode, "conc")) return mode_conc(host, port, argc > 4 ? atol(argv[4]) : 100,
                                                argc > 5 ? atol(argv[5]) : 3000);
    if (!strcmp(mode, "udp")) return mode_udp(host, port, argc > 4 ? atoi(argv[4]) : 64,
                                              argc > 5 ? atof(argv[5]) : 0,
                                              argc > 6 ? atol(argv[6]) : 5000);
    fprintf(stderr, "unknown mode %s\n", mode);
    return 2;
}
