/* libaudit rule construction, the code auditctl -a/-w/-F/-S and
 * augenrules' rule files go through: audit_rule_fieldpair_data,
 * audit_rule_interfield_comp_data, audit_rule_syscallbyname_data,
 * audit_add_watch and the name tables. One rule per input; each line is one
 * call, its first byte picks the API and the filter list. */
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "libaudit.h"

static const int lists[] = {
	AUDIT_FILTER_EXIT, AUDIT_FILTER_USER, AUDIT_FILTER_TASK,
	AUDIT_FILTER_EXCLUDE, AUDIT_FILTER_FS, AUDIT_FILTER_URING_EXIT,
	AUDIT_FILTER_EXIT, AUDIT_FILTER_EXIT,
};

static volatile long sink;

/* libaudit's per-rule state (lib/libaudit.c, declared in lib/private.h).
 * The rule builders set these as fields are added; auditctl clears them
 * before every rule in reset_vars() (src/auditctl.c). Clear them per input
 * and per new rule so each input's result depends only on that input. */
extern int _audit_permadded;
extern int _audit_archadded;
extern int _audit_syscalladded;
extern int _audit_exeadded;
extern int _audit_filterfsadded;
extern unsigned int _audit_elf;

static void reset_rule_state(void)
{
	_audit_permadded = 0;
	_audit_archadded = 0;
	_audit_syscalladded = 0;
	_audit_exeadded = 0;
	_audit_filterfsadded = 0;
	_audit_elf = 0U;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	char *buf = malloc(size + 1);
	if (!buf)
		return 0;
	memcpy(buf, data, size);
	buf[size] = 0;
	reset_rule_state();

	struct audit_rule_data *rule = audit_rule_create_data();
	if (!rule) {
		free(buf);
		return 0;
	}
	char *save = NULL;
	for (char *line = strtok_r(buf, "\n", &save); line;
	     line = strtok_r(NULL, "\n", &save)) {
		unsigned char op = (unsigned char)line[0];
		if (op == 0)
			continue;
		char *arg = line + 1;
		int flags = lists[(op >> 4) & 7];
		switch (op & 0xf) {
		case 0: case 1: case 2: case 3:
			sink += audit_rule_fieldpair_data(&rule, arg, flags);
			break;
		case 4: case 5:
			sink += audit_rule_interfield_comp_data(&rule, arg, flags);
			break;
		case 6: case 7:
			sink += audit_rule_syscallbyname_data(rule, arg);
			break;
		case 8:
			sink += audit_add_watch(&rule, arg);
			break;
		case 9:
			sink += audit_add_watch_dir(AUDIT_DIR, &rule, arg);
			break;
		case 10:
			sink += audit_rule_io_uringbyname_data(rule, arg);
			break;
		case 11:
			sink += audit_name_to_field(arg) + audit_name_to_errno(arg) +
				audit_name_to_ftype(arg) + audit_name_to_fstype(arg);
			break;
		case 12:
			sink += audit_name_to_syscall(arg, audit_name_to_machine("x86_64")) +
				audit_name_to_machine(arg);
			break;
		case 13:
			sink += audit_name_to_msg_type(arg) + audit_name_to_action(arg) +
				audit_name_to_flag(arg) + audit_name_to_uringop(arg);
			break;
		case 14:
			if (rule)
				sink += audit_update_watch_perms(rule, (int)strtol(arg, NULL, 0));
			break;
		default:
			reset_rule_state();
			audit_rule_free_data(rule);
			rule = audit_rule_create_data();
			break;
		}
		if (!rule)
			break;
	}
	audit_rule_free_data(rule);
	free(buf);
	return 0;
}
