/* audispd plugin .conf parser: load_pconfig() from audisp/audispd-pconfig.c
 * (the files auditd reads from plugins.d). */
#include "conf_file.h"
#include "audispd-pconfig.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	plugin_conf_t config;
	static char name[] = "plugin.conf";

	conf_write(name, data, size);
	int dirfd = open(conf_scratch_dir(), O_RDONLY | O_DIRECTORY);
	if (dirfd < 0)
		abort();
	clear_pconfig(&config);
	if (load_pconfig(&config, dirfd, name)) { /* rejected config */ }
	free_pconfig(&config);
	close(dirfd);
	return 0;
}
