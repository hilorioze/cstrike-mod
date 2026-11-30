#pragma once

#include <stdbool.h>

// the copy the game preloaded, as opposed to a rebuilt one loaded next to it
bool Reload_IsFirstCopy(void);

// once a second, take over a rebuilt library at `CSTRIKE_MOD_RELOAD_PATH` when it differs from the
// running one; true when the rebuilt code runs from now on
bool Reload_Poll(void);
