/* auparse feed interface (AUSOURCE_FEED), as used by every audisp plugin:
 * the input is pushed in chunks whose sizes come from the input itself,
 * events are delivered to a callback that walks them. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "au_walk.h"

static void cb(auparse_state_t *au, auparse_cb_event_t t, void *data)
{
	(void)data;
	if (t == AUPARSE_CB_EVENT_READY)
		au_walk_event(au);
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	if (size < 1)
		return 0;
	/* First byte: chunk-size seed; the rest is the stream. */
	unsigned seed = data[0];
	data++; size--;

	auparse_state_t *au = auparse_init(AUSOURCE_FEED, NULL);
	if (!au)
		return 0;
	auparse_add_callback(au, cb, NULL, NULL);
	size_t off = 0;
	unsigned i = 0;
	while (off < size) {
		size_t chunk = 1 + ((seed * 31u + i * 17u) % 97u);
		if (chunk > size - off)
			chunk = size - off;
		auparse_feed(au, (const char *)data + off, chunk);
		if ((i & 7) == 7)
			auparse_feed_age_events(au);
		off += chunk;
		i++;
	}
	auparse_flush_feed(au);
	auparse_destroy(au);
	return 0;
}
