/* Shared helper for the auparse harnesses: walk the current event the way a
 * consumer (ausearch --format, audisp plugins) does — every record, every
 * field, interpreted, plus the normalizer. */
#ifndef MAYHEM_AU_WALK_H
#define MAYHEM_AU_WALK_H
#include <stdlib.h>
#include <string.h>
#include "auparse.h"

static volatile size_t au_walk_sink;

static void au_sink(const char *s)
{
	if (s)
		au_walk_sink += strlen(s);
}

static void au_walk_event(auparse_state_t *au)
{
	const au_event_t *e = auparse_get_timestamp(au);
	if (e)
		au_walk_sink += e->milli + e->serial;
	au_walk_sink += auparse_get_time(au);
	char *node = (char *)auparse_get_node(au);
	au_sink(node);
	free(node);

	if (auparse_first_record(au) > 0) {
		do {
			au_walk_sink += auparse_get_type(au);
			au_sink(auparse_get_type_name(au));
			au_sink(auparse_get_record_text(au));
			if (auparse_first_field(au) > 0) {
				do {
					au_sink(auparse_get_field_name(au));
					au_sink(auparse_get_field_str(au));
					au_walk_sink += auparse_get_field_type(au);
					au_walk_sink += auparse_get_field_int(au);
					au_sink(auparse_interpret_field(au));
				} while (auparse_next_field(au) > 0);
			}
			au_sink(auparse_get_record_interpretations(au));
		} while (auparse_next_record(au) > 0);
	}

	if (auparse_normalize(au, NORM_OPT_ALL) == 0) {
		au_sink(auparse_normalize_get_event_kind(au));
		if (auparse_normalize_session(au) == 1)
			au_sink(auparse_interpret_field(au));
		if (auparse_normalize_subject_primary(au) == 1)
			au_sink(auparse_interpret_field(au));
		if (auparse_normalize_subject_secondary(au) == 1)
			au_sink(auparse_interpret_field(au));
		au_sink(auparse_normalize_subject_kind(au));
		if (auparse_normalize_subject_first_attribute(au) == 1) {
			do {
				au_sink(auparse_get_field_name(au));
				au_sink(auparse_interpret_field(au));
			} while (auparse_normalize_subject_next_attribute(au) == 1);
		}
		au_sink(auparse_normalize_get_action(au));
		if (auparse_normalize_object_primary(au) == 1)
			au_sink(auparse_interpret_field(au));
		if (auparse_normalize_object_secondary(au) == 1)
			au_sink(auparse_interpret_field(au));
		if (auparse_normalize_object_primary2(au) == 1)
			au_sink(auparse_interpret_field(au));
		if (auparse_normalize_object_first_attribute(au) == 1) {
			do {
				au_sink(auparse_get_field_name(au));
				au_sink(auparse_interpret_field(au));
			} while (auparse_normalize_object_next_attribute(au) == 1);
		}
		au_sink(auparse_normalize_object_kind(au));
		if (auparse_normalize_get_results(au) == 1)
			au_sink(auparse_interpret_field(au));
		au_sink(auparse_normalize_how(au));
		if (auparse_normalize_key(au) == 1)
			au_sink(auparse_interpret_field(au));
	}
}
#endif
