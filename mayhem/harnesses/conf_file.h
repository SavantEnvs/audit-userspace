/* Shared helper for the config-file harnesses.
 *
 * Every audit config loader refuses a file that is not owned by root
 * (fstat() + st_uid != 0), and the fuzz targets run unprivileged (uid 2000 /
 * 10000). This mocks that one piece of the ENVIRONMENT: fstat() of the
 * harness's own scratch config file reports owner root; every other fstat()
 * is the real syscall, unchanged. The parser itself is untouched.
 *
 * The scratch file lives in a private mkdtemp() dir under $TMPDIR (fallback
 * /tmp), created once and rewritten (truncated) for every input, so each
 * input's result depends only on that input. */
#ifndef MAYHEM_CONF_FILE_H
#define MAYHEM_CONF_FILE_H
#define _GNU_SOURCE
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static dev_t conf_dev;
static ino_t conf_ino;
static int conf_known;

int fstat(int fd, struct stat *st)
{
	int rc = (int)syscall(SYS_newfstatat, fd, "", st, AT_EMPTY_PATH);
	if (rc == 0 && conf_known && st->st_dev == conf_dev &&
	    st->st_ino == conf_ino)
		st->st_uid = 0;
	return rc;
}

static char conf_dir[4096];

static const char *conf_scratch_dir(void)
{
	if (!conf_dir[0]) {
		const char *t = getenv("TMPDIR");
		snprintf(conf_dir, sizeof(conf_dir), "%s/audit-conf-XXXXXX",
			 (t && *t) ? t : "/tmp");
		if (!mkdtemp(conf_dir))
			abort();
	}
	return conf_dir;
}

/* Write the input to <scratch dir>/<name>, mode 0600; returns the path. */
static const char *conf_write(const char *name, const uint8_t *data, size_t size)
{
	static char path[4200];
	snprintf(path, sizeof(path), "%s/%s", conf_scratch_dir(), name);
	int fd = open(path, O_WRONLY | O_CREAT | O_TRUNC, 0600);
	if (fd < 0)
		abort();
	size_t off = 0;
	while (off < size) {
		ssize_t n = write(fd, data + off, size - off);
		if (n <= 0)
			abort();
		off += (size_t)n;
	}
	fchmod(fd, 0600);
	struct stat st;
	if (syscall(SYS_newfstatat, fd, "", &st, AT_EMPTY_PATH) == 0) {
		conf_dev = st.st_dev;
		conf_ino = st.st_ino;
		conf_known = 1;
	}
	close(fd);
	return path;
}
#endif
