/* auparse on an in-memory audit log (AUSOURCE_BUFFER): event grouping,
 * record/field parsing, field interpretation and normalization. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "au_walk.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	/* AUSOURCE_BUFFER takes a NUL-terminated string (auparse.h). */
	char *buf = malloc(size + 1);
	if (!buf)
		return 0;
	memcpy(buf, data, size);
	buf[size] = 0;

	auparse_state_t *au = auparse_init(AUSOURCE_BUFFER, buf);
	if (au) {
		auparse_set_escape_mode(au, AUPARSE_ESC_TTY);
		while (auparse_next_event(au) > 0)
			au_walk_event(au);
		auparse_destroy(au);
	}
	free(buf);
	return 0;
}
