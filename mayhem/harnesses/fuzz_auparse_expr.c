/* auparse search-expression language (ausearch_add_expression): lexer,
 * parser and evaluator. Input = expression, NUL, audit log text. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "auparse.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char *buf = malloc(size + 2);
	if (!buf)
		return 0;
	memcpy(buf, data, size);
	buf[size] = 0;
	buf[size + 1] = 0;
	const char *expr = buf;
	const char *log = buf + strlen(buf) + 1;   /* empty if no NUL in input */

	auparse_state_t *au = auparse_init(AUSOURCE_BUFFER, log);
	if (au) {
		char *err = NULL;
		if (ausearch_add_expression(au, expr, &err, AUSEARCH_RULE_CLEAR) == 0) {
			ausearch_set_stop(au, AUSEARCH_STOP_EVENT);
			int n = 0;
			while (ausearch_next_event(au) > 0 && n++ < 1000) {
				if (auparse_next_event(au) <= 0)
					break;
			}
		}
		free(err);
		auparse_destroy(au);
	}
	free(buf);
	return 0;
}
