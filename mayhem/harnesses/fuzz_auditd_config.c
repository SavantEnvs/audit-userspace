/* auditd.conf parser: load_config() from src/auditd-config.c (keyword
 * parsers, size/time values via time_string_to_seconds, action/exe paths). */
#include "conf_file.h"
#include "auditd-config.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct daemon_conf config;

	conf_write("auditd.conf", data, size);
	if (set_config_dir(conf_scratch_dir()))
		return 0;
	clear_config(&config);
	load_config(&config, TEST_AUDITD);
	free_config(&config);   /* also frees the config dir/file set above */
	return 0;
}
