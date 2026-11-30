#include <X11/X.h>
#include <X11/Xlib.h>
#include <dlfcn.h>
#include <string.h>

#include "hooks/clipboard.h"
#include "loader.h"

clipboard_orig_funcs_t g_clipboardOrigFuncs;

static Atom g_selectionTarget;
// NOLINTNEXTLINE(readability-identifier-naming)
static int (*g_pfnSDL_SetClipboardTextOriginal)(const char* text);

// NOLINTNEXTLINE(readability-identifier-naming)
int Clipboard_NextEvent(Display* display, XEvent* event) {
  int iResult = g_clipboardOrigFuncs.pfnXNextEvent(display, event);
  if (event->type == SelectionRequest)
    g_selectionTarget = event->xselectionrequest.target;

  return iResult;
}

// NOLINTBEGIN(readability-identifier-naming)
Status Clipboard_SendEvent(Display* display, Window window, Bool propagate, long eventMask,
                           XEvent* event) {
  // bundled sdl replies with the clipboard text's type in `target` instead of the requested one, so
  // the xwayland clipboard bridge ignores its `TARGETS` reply and never exports the text to wayland
  if (event->type == SelectionNotify)
    event->xselection.target = g_selectionTarget;

  return g_clipboardOrigFuncs.pfnXSendEvent(display, window, propagate, eventMask, event);
}
// NOLINTEND(readability-identifier-naming)

// vgui's `CopySelected` puts `\r` before every `\n` for the windows clipboard, and other programs
// paste it as a stray character
// NOLINTNEXTLINE(readability-identifier-naming)
__attribute__((visibility("default"))) int SDL_SetClipboardText(const char* text) {
  if (!g_pfnSDL_SetClipboardTextOriginal) {
    void* pLibrary = dlopen("libSDL2-2.0.so.0", RTLD_NOW | RTLD_NOLOAD);
    g_pfnSDL_SetClipboardTextOriginal = RealDlsym(pLibrary, "SDL_SetClipboardText");
  }

  char szConverted[strlen(text) + 1];
  char* pszEnd = szConverted;
  for (const char* c = text; *c; c++) {
    if (c[0] != '\r' || c[1] != '\n')
      *pszEnd++ = *c;
  }
  *pszEnd = '\0';

  return g_pfnSDL_SetClipboardTextOriginal(szConverted);
}
