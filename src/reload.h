#pragma once

#include <stdbool.h>

// the copy the game preloaded, as opposed to a rebuilt one loaded next to it
bool Reload_IsFirstCopy(void);

// once a second, take over a rebuilt library linked at `CSTRIKE_MOD_RELOAD_PATH` while the game
// runs; true when the rebuilt code runs from now on
bool Reload_Poll(void);
