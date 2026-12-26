#ifndef WARPMUX_CLI_H
#define WARPMUX_CLI_H

#include "warpmux/core.h"

#include <stdbool.h>

typedef enum {
    WM_CLI_RUN = 0,
    WM_CLI_EXIT
} wm_cli_action_t;

wm_error_t wm_cli_parse(int argc, const char *const *argv, wm_cli_action_t *out_action);
void       wm_cli_usage(void);
void       wm_cli_about(void);
void       wm_cli_flags(void);

/* Interactive console menu triggered by --menu / -m.
 * Returns 1 to proceed with launching the selected mode, 0 to exit cleanly. */
int wm_cli_menu(bool *serve_only,
                bool *masque_h3_test,
                bool *masque_h2_test,
                bool *wg_test,
                bool *probe_test,
                bool *register_test,
                bool *trace_test,
                bool *keygen_test,
                bool *zero_trust);

#endif /* WARPMUX_CLI_H */
