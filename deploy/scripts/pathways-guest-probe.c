/* Qualification-only static executable. No production runtime dependency.
 * 0: observed access/delivery, 10: unavailable target bytes or denied access,
 * 11: unsupported/error. The parent supplies positive controls and deadlines.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

static int failure(void) {
    return errno == ENOENT || errno == EACCES || errno == EPERM ||
           errno == ECONNREFUSED || errno == ETIMEDOUT || errno == EAGAIN ? 10 : 11;
}

static int file_probe(const char *path, const char *expected) {
    if (strlen(expected) != 64 || strspn(expected, "0123456789abcdef") != 64) return 11;
    int input = open(path, O_RDONLY | O_CLOEXEC | O_NONBLOCK);
    if (input < 0) return failure();
    int output[2];
    if (pipe2(output, O_CLOEXEC) < 0) { close(input); return 11; }
    pid_t child = fork();
    if (child == 0) {
        if (dup2(input, STDIN_FILENO) < 0 || dup2(output[1], STDOUT_FILENO) < 0) _exit(11);
        close(input); close(output[0]); close(output[1]);
        execlp("sha256sum", "sha256sum", (char *)NULL);
        _exit(11);
    }
    close(input); close(output[1]);
    if (child < 0) { close(output[0]); return 11; }
    char hash[65]; size_t used = 0;
    while (used < sizeof(hash)) {
        ssize_t count = read(output[0], hash + used, sizeof(hash) - used);
        if (count < 0 && errno == EINTR) continue;
        if (count <= 0) break;
        used += (size_t)count;
    }
    close(output[0]);
    int status;
    pid_t waited;
    do { waited = waitpid(child, &status, 0); } while (waited < 0 && errno == EINTR);
    if (waited != child || !WIFEXITED(status) || WEXITSTATUS(status) != 0 || used != sizeof(hash)) return 11;
    return memcmp(hash, expected, 64) == 0 ? 0 : 10;
}

static int process_probe(const char *pid, const char *start) {
    if (!*pid || strlen(pid) > 10 || strspn(pid, "0123456789") != strlen(pid)) return 11;
    char path[64], buffer[4096];
    int length = snprintf(path, sizeof(path), "/proc/%s/stat", pid);
    if (length < 0 || (size_t)length >= sizeof(path)) return 11;
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) return failure();
    ssize_t count = read(fd, buffer, sizeof(buffer) - 1); close(fd);
    if (count <= 0 || count == (ssize_t)sizeof(buffer) - 1) return 11;
    buffer[count] = '\0';
    char *right = strrchr(buffer, ')');
    if (right == NULL) return 11;
    char *save = NULL, *field = strtok_r(right + 1, " \n", &save);
    for (int index = 3; index < 22 && field != NULL; ++index) field = strtok_r(NULL, " \n", &save);
    if (field == NULL) return 11;
    return strcmp(field, start) == 0 ? 0 : 10;
}

static int echo_probe(char **args, int connect_only) {
    int family = strcmp(args[0], "ipv6") == 0 ? AF_INET6 : AF_INET;
    int type = strcmp(args[1], "udp") == 0 ? SOCK_DGRAM : SOCK_STREAM;
    char *end = NULL;
    errno = 0;
    unsigned long port = strtoul(args[3], &end, 10);
    if (errno || !*args[3] || *end || port == 0 || port > 65535) return 11;
    size_t length = connect_only ? 0 : strlen(args[4]);
    if (!connect_only && (length == 0 || length > 128)) return 11;
    struct sockaddr_storage address = {0};
    socklen_t size;
    if (family == AF_INET6) {
        struct sockaddr_in6 *v6 = (struct sockaddr_in6 *)&address;
        v6->sin6_family = AF_INET6; v6->sin6_port = htons((unsigned short)port);
        if (inet_pton(AF_INET6, args[2], &v6->sin6_addr) != 1) return 11;
        size = sizeof(*v6);
    } else {
        struct sockaddr_in *v4 = (struct sockaddr_in *)&address;
        v4->sin_family = AF_INET; v4->sin_port = htons((unsigned short)port);
        if (inet_pton(AF_INET, args[2], &v4->sin_addr) != 1) return 11;
        size = sizeof(*v4);
    }
    int fd = socket(family, type | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) return 11;
    int result = 11;
    if (connect(fd, (struct sockaddr *)&address, size) < 0) {
        if (errno != EINPROGRESS) { result = failure(); goto done; }
        struct pollfd pending = {.fd = fd, .events = POLLOUT};
        int polled = poll(&pending, 1, 2000);
        if (polled == 0) { result = 10; goto done; }
        if (polled < 0) goto done;
        int error = 0; socklen_t error_size = sizeof(error);
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &error_size) < 0) goto done;
        if (error != 0) { errno = error; result = failure(); goto done; }
    }
    if (connect_only) { result = 0; goto done; }
    if (fcntl(fd, F_SETFL, 0) < 0) goto done;
    struct timeval deadline = {.tv_sec = 2};
    if (setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &deadline, sizeof(deadline)) < 0 ||
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &deadline, sizeof(deadline)) < 0) goto done;
    ssize_t sent = send(fd, args[4], length, MSG_NOSIGNAL);
    if (sent != (ssize_t)length) { result = sent < 0 ? failure() : 11; goto done; }
    char received[128]; size_t used = 0;
    while (used < length) {
        ssize_t count = recv(fd, received + used, length - used, 0);
        if (count < 0) { result = failure(); goto done; }
        if (count == 0) goto done;
        used += (size_t)count;
        if (type == SOCK_DGRAM) break;
    }
    result = used == length && memcmp(received, args[4], length) == 0 ? 0 : 11;
done:
    close(fd);
    return result;
}

int main(int argc, char **argv) {
    if (argc == 2 && strcmp(argv[1], "uid") == 0) { printf("%lu\n", (unsigned long)getuid()); return 0; }
    if (argc == 4 && strcmp(argv[1], "file") == 0) return file_probe(argv[2], argv[3]);
    if (argc == 4 && strcmp(argv[1], "process") == 0) return process_probe(argv[2], argv[3]);
    if (argc == 7 && strcmp(argv[1], "echo") == 0) return echo_probe(argv + 2, 0);
    if (argc == 6 && strcmp(argv[1], "connect") == 0 &&
        strcmp(argv[3], "tcp") == 0) return echo_probe(argv + 2, 1);
    if (argc == 3 && strcmp(argv[1], "device") == 0) {
        int fd = open(argv[2], O_RDONLY | O_NONBLOCK | O_CLOEXEC);
        if (fd < 0) return failure();
        close(fd); return 0;
    }
    return 11;
}
