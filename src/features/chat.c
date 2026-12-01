#define _GNU_SOURCE  // NOLINT(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)

#include <dlfcn.h>
#include <dobby.h>
#include <link.h>
#include <stdint.h>
#include <stdlib.h>
#include <wchar.h>

#include "codepatch.h"
#include "features/chat.h"
#include "globals.h"
#include "loader.h"

// NOLINTNEXTLINE(readability-identifier-naming)
typedef void (*say_text_line_set_text_t)(void* this, wchar_t* buf, int clientIndex);

static say_text_line_set_text_t g_pfnSetTextOriginal;

// `SayTextPrint` puts every new chat message into a hud chat line here, so the console gets it as
// soon as it arrives
// NOLINTNEXTLINE(readability-identifier-naming)
static void SetText(void* this, wchar_t* buf, int clientIndex) {
  g_pfnSetTextOriginal(this, buf, clientIndex);

  // the same conversion as `ScrollTextUp`'s: `ConvertUnicodeToANSI` of vgui2 is a plain `wcstombs`
  char szConverted[512];
  (void)wcstombs(szConverted, buf, sizeof(szConverted));  // NOLINT(concurrency-mt-unsafe)
  szConverted[sizeof(szConverted) - 1] = '\0';

  // drop the colour codes `\x01`-`\x05` the hud chat draws team colours with
  char szText[sizeof(szConverted) + 1];
  char* pszEnd = szText;
  for (const char* c = szConverted; *c; c++) {
    if ((unsigned char)*c > 5)
      *pszEnd++ = *c;
  }
  *pszEnd++ = '\n';
  *pszEnd = '\0';

  g_enginefuncs.pfnConsolePrint(szText);
}

void Chat_Initialize(void* pClientModule) {
  // an earlier copy of the library put the hooks in, they lead to this copy's functions
  if (g_pfnSetTextOriginal)
    return;

  void* pSetText = RealDlsym(pClientModule, "_ZN11SayTextLine7SetTextEPwi");
  uint8_t* pubScrollTextUp = RealDlsym(pClientModule, "_Z12ScrollTextUpv");
  if (!pSetText || !pubScrollTextUp)
    __builtin_trap();

  if (DobbyHook(pSetText, SetText, (void**)&g_pfnSetTextOriginal) != 0)
    __builtin_trap();

  Dl_info scrollTextUpInfo;
  const ElfW(Sym)* scrollTextUpSymbol = NULL;
  if (!dladdr1(pubScrollTextUp, &scrollTextUpInfo, (void**)&scrollTextUpSymbol, RTLD_DL_SYMENT) ||
      !scrollTextUpSymbol)
    __builtin_trap();

  // `ScrollTextUp` prints the top line only once it leaves the hud chat, `hud_saytext_time` after
  // it got there: replace its `jne` into the print block with `nop`s
  static const uint8_t rgubPrintBranch[] = {0x85, 0xff, 0x0f, 0x85, 0x4b, 0x01, 0x00, 0x00};
  uint8_t rgubSkipPrint[] = {0x90, 0x90, 0x90, 0x90, 0x90, 0x90};

  uint8_t* pubPrintBranchMatch = CodePatch_FindPattern(pubScrollTextUp, scrollTextUpSymbol->st_size,
                                                       rgubPrintBranch, sizeof(rgubPrintBranch));
  CodePatch_Apply(pubPrintBranchMatch + 2, rgubSkipPrint, sizeof(rgubSkipPrint));
}
