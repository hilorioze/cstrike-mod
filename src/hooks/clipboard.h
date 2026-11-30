#pragma once

#include <X11/X.h>
#include <X11/Xlib.h>

typedef struct {
  // NOLINTBEGIN(readability-identifier-naming)
  int (*pfnXNextEvent)(Display* display, XEvent* event);
  Status (*pfnXSendEvent)(Display* display, Window window, Bool propagate, long eventMask,
                          XEvent* event);
  // NOLINTEND(readability-identifier-naming)
} clipboard_orig_funcs_t;

extern clipboard_orig_funcs_t g_clipboardOrigFuncs;

// NOLINTBEGIN(readability-identifier-naming)
int Clipboard_NextEvent(Display* display, XEvent* event);
Status Clipboard_SendEvent(Display* display, Window window, Bool propagate, long eventMask,
                           XEvent* event);
// NOLINTEND(readability-identifier-naming)
