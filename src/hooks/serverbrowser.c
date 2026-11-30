#define _GNU_SOURCE  // NOLINT(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)

#include <dlfcn.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "loader.h"
#include "steam/abi.h"

static void (*g_pfnOnRemoveFromFavoritesOriginal)(void* page);

// NOLINTBEGIN(readability-identifier-naming)
static void* (*g_pfnFindChildByName)(void* panel, const char* childName, bool recurseDown);
static int (*g_pfnGetSelectedItemsCount)(void* this);
static int (*g_pfnGetSelectedItem)(void* this, int selectionIndex);
static unsigned int (*g_pfnGetItemUserData)(void* this, int itemID);
static void* (*g_pfnGetItem)(void* this, int itemID);
static const char* (*g_pfnGetString)(void* this, const char* keyName, const char* defaultValue);
// NOLINTEND(readability-identifier-naming)
static ISteamMatchmaking* (*g_pfnSteamMatchmaking)(void);

static void ResolveServerBrowser(void* page) {
  Dl_info info;
  dladdr(*(void**)page, &info);
  void* pLibrary = dlopen(info.dli_fname, RTLD_NOW | RTLD_NOLOAD);

  g_pfnOnRemoveFromFavoritesOriginal =
      RealDlsym(pLibrary, "_ZN14CFavoriteGames21OnRemoveFromFavoritesEv");
  g_pfnFindChildByName = RealDlsym(pLibrary, "_ZN5vgui25Panel15FindChildByNameEPKcb");
  g_pfnGetSelectedItemsCount = RealDlsym(pLibrary, "_ZN5vgui29ListPanel21GetSelectedItemsCountEv");
  g_pfnGetSelectedItem = RealDlsym(pLibrary, "_ZN5vgui29ListPanel15GetSelectedItemEi");
  g_pfnGetItemUserData = RealDlsym(pLibrary, "_ZN5vgui29ListPanel15GetItemUserDataEi");
  g_pfnGetItem = RealDlsym(pLibrary, "_ZN5vgui29ListPanel7GetItemEi");
  g_pfnGetString = RealDlsym(pLibrary, "_ZN9KeyValues9GetStringEPKcS1_");
  g_pfnSteamMatchmaking = RealDlsym(pLibrary, "SteamMatchmaking");
}

static void RemoveFavorite(ISteamMatchmaking* pMatchmaking, const char* pszAddress) {
  int iCount = pMatchmaking->vtable->GetFavoriteGameCount(pMatchmaking);

  for (int i = 0; i < iCount; i++) {
    AppId_t appID = 0;
    uint32_t unIp = 0;
    uint16_t usConnPort = 0;
    uint16_t usQueryPort = 0;
    uint32_t unFlags = 0;
    uint32_t unLastPlayed = 0;
    pMatchmaking->vtable->GetFavoriteGame(pMatchmaking, i, &appID, &unIp, &usConnPort, &usQueryPort,
                                          &unFlags, &unLastPlayed);
    if (!(unFlags & k_unFavoriteFlagFavorite))  // NOLINT(hicpp-signed-bitwise)
      continue;

    // the row's `IPAddr` is `netadr_t::ToString` of the server
    char szFavoriteAddress[32];
    // NOLINTNEXTLINE(clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling)
    (void)snprintf(szFavoriteAddress, sizeof(szFavoriteAddress), "%u.%u.%u.%u:%u", unIp >> 24U,
                   (unIp >> 16U) & 0xffU, (unIp >> 8U) & 0xffU, unIp & 0xffU, usConnPort);
    if (strcmp(szFavoriteAddress, pszAddress) == 0) {
      pMatchmaking->vtable->RemoveFavoriteGame(pMatchmaking, appID, unIp, usConnPort, usQueryPort,
                                               k_unFavoriteFlagFavorite);

      return;
    }
  }
}

// a favorite answering a ping after a connect gets a new row with a negative server id that
// `GetServerDetails` doesn't know, so the original skips it until a refresh: find it in steam's
// favorites by address and remove it, steam's callback then drops the row
__attribute__((visibility("default"))) void OnRemoveFromFavorites(void* page) __asm__(
    "_ZN14CFavoriteGames21OnRemoveFromFavoritesEv");

void OnRemoveFromFavorites(void* page) {
  if (!g_pfnOnRemoveFromFavoritesOriginal)
    ResolveServerBrowser(page);

  ISteamMatchmaking* pMatchmaking = g_pfnSteamMatchmaking();
  void* pGameList = g_pfnFindChildByName(page, "gamelist", false);
  int iCount = g_pfnGetSelectedItemsCount(pGameList);

  for (int i = 0; i < iCount; i++) {
    int itemID = g_pfnGetSelectedItem(pGameList, i);
    int iServerId = (int)g_pfnGetItemUserData(pGameList, itemID);
    if (iServerId < 0)
      RemoveFavorite(pMatchmaking, g_pfnGetString(g_pfnGetItem(pGameList, itemID), "IPAddr", ""));
  }

  g_pfnOnRemoveFromFavoritesOriginal(page);
}
