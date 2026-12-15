#define _POSIX_C_SOURCE 200809L

#include <errno.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#define NONCE_MAX 32
#define SIGNAL_MAX 16
#define RECORDS_PER_BURST 2048
#define PAYLOAD "0123456789abcdef0123456789abcdef0123456789abcdef"

static int write_all(int fd, const char *buf, size_t len) {
    while (len != 0) {
        ssize_t n = write(fd, buf, len);
        if (n > 0) {
            buf += (size_t)n;
            len -= (size_t)n;
        } else if (n < 0 && errno == EINTR) {
            continue;
        } else {
            return -1;
        }
    }
    return 0;
}

static int valid_nonce(const char *nonce) {
    size_t len = strlen(nonce);
    if (len == 0 || len > NONCE_MAX) return 0;
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)nonce[i];
        if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
              (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-')) {
            return 0;
        }
    }
    return 1;
}

static int emit_burst(const char *nonce, unsigned phase) {
    char record[192];
    unsigned first = phase == 1 ? 0u : RECORDS_PER_BURST;
    for (unsigned i = 0; i < RECORDS_PER_BURST; ++i) {
        int n = snprintf(record, sizeof(record),
                         "WP7 nonce=%s phase=%u seq=%04u payload=%s\n",
                         nonce, phase, first + i, PAYLOAD);
        if (n < 0 || (size_t)n >= sizeof(record) || write_all(STDOUT_FILENO, record, (size_t)n) < 0)
            return -1;
    }
    return 0;
}

/* Read exactly one bounded newline-terminated control signal. */
static int read_signal(char *signal) {
    size_t used = 0;
    for (;;) {
        char c;
        ssize_t n = read(STDIN_FILENO, &c, 1);
        if (n == 0) return 0; /* disconnect/EOF */
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (c == '\0') return -1;
        if (c == '\n') {
            signal[used] = '\0';
            return 1;
        }
        if (used + 1 >= SIGNAL_MAX) return -1;
        signal[used++] = c;
}
}

int main(int argc, char **argv) {
    if (argc != 3 || strcmp(argv[1], "-c") != 0 || !valid_nonce(argv[2])) return 64;
    if (isatty(STDIN_FILENO) || isatty(STDOUT_FILENO)) return 64;
    const char *nonce = argv[2];
    char signal[SIGNAL_MAX];
    int result = read_signal(signal);
    if (result != 1 || strcmp(signal, "phase1") != 0) return 65;
    if (emit_burst(nonce, 1) < 0) return 74;
    {
        char marker[128];
        int n = snprintf(marker, sizeof(marker), "WP7-PHASE1-DONE nonce=%s\n", nonce);
        if (n < 0 || (size_t)n >= sizeof(marker) || write_all(STDOUT_FILENO, marker, (size_t)n) < 0) return 74;
    }

    result = read_signal(signal);
    if (result != 1 || strcmp(signal, "phase2") != 0) return 65;
    if (emit_burst(nonce, 2) < 0) return 74;
    {
        char marker[128];
        int n = snprintf(marker, sizeof(marker), "WP7-BARRIER nonce=%s\n", nonce);
        if (n < 0 || (size_t)n >= sizeof(marker) || write_all(STDOUT_FILENO, marker, (size_t)n) < 0) return 74;
    }

    result = read_signal(signal);
    if (result != 1 || strcmp(signal, "release") != 0) return 65;
    {
        char marker[128];
        int n = snprintf(marker, sizeof(marker), "WP7-RELEASE nonce=%s\n", nonce);
        if (n < 0 || (size_t)n >= sizeof(marker) || write_all(STDOUT_FILENO, marker, (size_t)n) < 0) return 74;
    }
    return 0;
}
