/* audisp-remote.conf parser: load_config() from
 * audisp/plugins/remote/remote-config.c. */
#include "conf_file.h"
#include "remote-config.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	remote_conf_t config;
	const char *path = conf_write("audisp-remote.conf", data, size);

	clear_config(&config);
	load_config(&config, path);
	free_config(&config);
	return 0;
}
