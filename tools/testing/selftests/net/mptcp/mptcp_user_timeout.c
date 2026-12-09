// SPDX-License-Identifier: GPL-2.0
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/mptcp.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

#ifndef TCP_IS_MPTCP
#define TCP_IS_MPTCP 43
#endif
#ifndef SOL_MPTCP
#define SOL_MPTCP 284
#endif

#ifndef MPTCP_INFO
#define MPTCP_INFO 1
#endif

#define PORT 12001
#define USER_TIMEOUT_MS 3200
#define TEST_TIMEOUT_MS 8500

static void require(bool ok, const char *what)
{
	if (!ok) {
		fprintf(stderr, "%s (errno=%d)\n", what, errno);
		exit(EXIT_FAILURE);
	}
}

static long ms(void)
{
	struct timespec ts;

	require(!clock_gettime(CLOCK_MONOTONIC, &ts), "clock_gettime");
	return ts.tv_sec * 1000L + ts.tv_nsec / 1000000;
}

static int timeout_opt(int fd)
{
	int val;
	socklen_t len = sizeof(val);

	require(!getsockopt(fd, IPPROTO_TCP, TCP_USER_TIMEOUT, &val, &len),
		"get TCP_USER_TIMEOUT");
	return val;
}

static bool negotiated(int fd)
{
	int val;
	socklen_t len = sizeof(val);

	require(!getsockopt(fd, IPPROTO_TCP, TCP_IS_MPTCP, &val, &len),
		"get TCP_IS_MPTCP");
	return val;
}

static void marker(const char *path)
{
	int fd = open(path, O_WRONLY | O_CREAT | O_EXCL, 0600);

	require(fd >= 0, "signal test readiness");
	close(fd);
}

static void echo_server(int fd, struct sockaddr_in *addr, const char *ready)
{
	char byte;
	int peer, one = 1;

	require(!setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one)),
		"reuse listen address");
	addr->sin_addr.s_addr = htonl(INADDR_ANY);
	require(!bind(fd, (void *)addr, sizeof(*addr)), "bind");
	require(!listen(fd, 1), "listen");
	marker(ready);
	peer = accept(fd, NULL, NULL);
	require(peer >= 0, "accept");
	while (read(peer, &byte, 1) == 1)
		if (send(peer, &byte, 1, MSG_NOSIGNAL) != 1)
			break;
	close(peer);
}

static void expect_echo(int fd, struct pollfd *pfd)
{
	char byte;

	pfd->events = POLLIN;
	require(poll(pfd, 1, TEST_TIMEOUT_MS) == 1, "echo readiness");
	require(read(fd, &byte, 1) == 1 && byte == 'x', "echo data");
}

int main(int argc, char **argv)
{
	struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = htons(PORT) };
	int fd, val = USER_TIMEOUT_MS, zero = 0, bad = -1;
	bool fallback, survive, server;
	struct pollfd pfd;
	socklen_t len;
	long start;

	require(argc == 5, "usage: MODE ADDRESS READY GO");
	fallback = !strcmp(argv[1], "fallback");
	survive = !strcmp(argv[1], "survive");
	server = !strcmp(argv[1], "tcp-server") || !strcmp(argv[1], "mptcp-server");
	fd = socket(AF_INET, SOCK_STREAM,
		    !strcmp(argv[1], "tcp-server") ? IPPROTO_TCP : IPPROTO_MPTCP);
	require(fd >= 0, "open test socket");
	if (server) {
		echo_server(fd, &addr, argv[3]);
		return 0;
	}

	require(inet_pton(AF_INET, argv[2], &addr.sin_addr) == 1, "parse address");
	require(!setsockopt(fd, IPPROTO_TCP, TCP_USER_TIMEOUT, &val, sizeof(val)),
		"set TCP_USER_TIMEOUT before connect");
	require(!connect(fd, (void *)&addr, sizeof(addr)), "connect");
	require(negotiated(fd) != fallback, "verify negotiated protocol");
	require(timeout_opt(fd) == val, "initial timeout value");
	if (!fallback) {
		require(setsockopt(fd, IPPROTO_TCP, TCP_USER_TIMEOUT, &bad,
				   sizeof(bad)) == -1 && errno == EINVAL,
			"reject negative timeout");
		require(!setsockopt(fd, IPPROTO_TCP, TCP_USER_TIMEOUT, &zero,
				    sizeof(zero)) && !timeout_opt(fd),
			"disable and read back timeout");
		require(!setsockopt(fd, IPPROTO_TCP, TCP_USER_TIMEOUT, &val,
				    sizeof(val)) && timeout_opt(fd) == val,
			"restore and read back timeout");
	}
	pfd = (struct pollfd){ .fd = fd };
	require(send(fd, "x", 1, MSG_NOSIGNAL) == 1, "initial send");
	expect_echo(fd, &pfd);

	if (survive) {
		struct mptcp_info info;
		long deadline = ms() + 4000;

		do {
			memset(&info, 0, sizeof(info));
			len = sizeof(info);
			require(!getsockopt(fd, SOL_MPTCP, MPTCP_INFO, &info, &len),
				"read MPTCP_INFO");
			if (info.mptcpi_subflows)
				break;
			usleep(20000);
		} while (ms() < deadline);
		require(info.mptcpi_subflows > 0, "additional subflow established");
	}

	marker(argv[3]);
	start = ms();
	while (access(argv[4], F_OK)) {
		require(ms() - start < 5000, "wait for path impairment");
		usleep(10000);
	}
	start = ms();
	require(send(fd, "x", 1, MSG_NOSIGNAL) == 1, "send after path loss");
	if (survive) {
		for (int n = 0; n < 5; ++n) {
			expect_echo(fd, &pfd);
			usleep(800000);
			if (n < 4)
				require(send(fd, "x", 1, MSG_NOSIGNAL) == 1,
					"send over surviving path");
		}
		require(negotiated(fd), "surviving connection remains MPTCP");
	} else {
		pfd.events = 0;
		require(poll(&pfd, 1, TEST_TIMEOUT_MS) == 1,
			"timeout notification");
		len = sizeof(val);
		require(!getsockopt(fd, SOL_SOCKET, SO_ERROR, &val, &len) &&
			val == ETIMEDOUT, "timeout error is ETIMEDOUT");
		printf("elapsed %ld ms\n", ms() - start);
		require(ms() - start >= USER_TIMEOUT_MS / 2,
			"timeout must not fire immediately");
	}
	close(fd);
	return 0;
}
