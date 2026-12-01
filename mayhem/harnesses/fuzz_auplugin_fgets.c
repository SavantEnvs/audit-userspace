/* auplugin_fgets_r: the buffered line reader every audisp plugin uses on
 * the dispatcher pipe. The stream comes in through a pipe; the first byte
 * picks the caller's buffer length. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include "auplugin.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size < 1 || size > 60000)   /* stays under the pipe buffer: one write, no blocking */
		return -1;
	size_t blens[] = { 2, 8, 64, 256, 1024, 8192, 16384, 65536 };
	size_t blen = blens[data[0] & 7];
	data++; size--;

	int fds[2];
	if (pipe(fds))
		return 0;
	if (size && write(fds[1], data, size) != (ssize_t)size) {
		close(fds[0]); close(fds[1]);
		return 0;
	}
	close(fds[1]);

	char *buf = malloc(blen);
	auplugin_fgets_state_t *st = auplugin_fgets_init();
	if (st && buf) {
		int guard = 0;
		while (guard++ < 100000) {
			int rc = auplugin_fgets_r(st, buf, blen, fds[0]);
			if (rc > 0)
				continue;
			if (auplugin_fgets_more_r(st, blen))
				continue;
			if (rc < 0 || auplugin_fgets_eof_r(st))
				break;
		}
	}
	auplugin_fgets_destroy(st);
	free(buf);
	close(fds[0]);
	return 0;
}
