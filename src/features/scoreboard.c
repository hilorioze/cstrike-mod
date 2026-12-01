#define _GNU_SOURCE  // NOLINT(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)

#include <dlfcn.h>
#include <dobby.h>
#include <link.h>
#include <stdbool.h>
#include <stdint.h>

#include "codepatch.h"
#include "cstrike/abi.h"
#include "cstrike/player_state.h"
#include "features/scoreboard.h"
#include "globals.h"
#include "goldsrc/abi.h"
#include "loader.h"
#include "steam/abi.h"

// NOLINTBEGIN(readability-identifier-naming)
typedef void (*scoreboard_update_player_info_t)(void* this);
typedef void (*scoreboard_update_player_avatar_t)(void* this, int playerIndex, void* kv);
// NOLINTEND(readability-identifier-naming)

static uint8_t* g_pubScoreboardAddSection;
static uint8_t* g_pubScoreboardConstructor;
static uint8_t* g_pubScoreboardUpdateTeamInfo;
static uint8_t* g_pubScoreboardUpdateColumnInAllSections;
static scoreboard_update_player_info_t g_pfnScoreboardUpdateTeamInfoOriginal;
static scoreboard_update_player_info_t g_pfnScoreboardUpdatePlayerInfo;
static scoreboard_update_player_info_t g_pfnScoreboardUpdatePlayerInfoOriginal;
static scoreboard_update_player_avatar_t g_pfnScoreboardUpdatePlayerAvatar;
static scoreboard_update_player_avatar_t g_pfnScoreboardUpdatePlayerAvatarOriginal;
static extra_player_info_t* g_pScoreboardPlayerExtraInfo;
static ISteamFriends* (*g_pfnSteamFriends)(void);
static uint64_t g_rgulScoreboardRequestedSteamIds[MAX_PLAYERS + 1];

int Scoreboard_GetPlayerTeam(int index) {
  return g_pScoreboardPlayerExtraInfo[index].teamnumber;
}

int Scoreboard_IsPlayerDead(int index) {
  return g_pScoreboardPlayerExtraInfo[index].dead;
}

static void ResolveScoreboardSymbols(void* pClientModule) {
  g_pubScoreboardAddSection =
      RealDlsym(pClientModule, "_ZN25CCSClientScoreBoardDialog10AddSectionEii");
  g_pubScoreboardConstructor =
      RealDlsym(pClientModule, "_ZN25CCSClientScoreBoardDialogC1EPN5vgui25PanelE");
  g_pubScoreboardUpdateTeamInfo =
      RealDlsym(pClientModule, "_ZN25CCSClientScoreBoardDialog14UpdateTeamInfoEv");
  g_pubScoreboardUpdateColumnInAllSections = RealDlsym(
      pClientModule, "_ZN25CCSClientScoreBoardDialog25UpdateColumnInAllSectionsEPKcPKwib");
  g_pfnScoreboardUpdatePlayerInfo =
      RealDlsym(pClientModule, "_ZN25CCSClientScoreBoardDialog16UpdatePlayerInfoEv");
  g_pfnScoreboardUpdatePlayerAvatar =
      RealDlsym(pClientModule, "_ZN25CCSClientScoreBoardDialog18UpdatePlayerAvatarEiP9KeyValues");
  g_pScoreboardPlayerExtraInfo = RealDlsym(pClientModule, "g_PlayerExtraInfo");
  g_pfnSteamFriends = RealDlsym(pClientModule, "SteamFriends");

  if (!g_pubScoreboardAddSection || !g_pubScoreboardConstructor || !g_pubScoreboardUpdateTeamInfo ||
      !g_pubScoreboardUpdateColumnInAllSections || !g_pfnScoreboardUpdatePlayerInfo ||
      !g_pfnScoreboardUpdatePlayerAvatar || !g_pScoreboardPlayerExtraInfo || !g_pfnSteamFriends)
    __builtin_trap();
}

static void PatchScoreboardSpectatorSection(void) {
  Dl_info constructorInfo;
  const ElfW(Sym)* constructorSymbol = NULL;
  if (!dladdr1(g_pubScoreboardConstructor, &constructorInfo, (void**)&constructorSymbol,
               RTLD_DL_SYMENT) ||
      !constructorSymbol)
    __builtin_trap();

  // include spectator team `3` in `m_iNumTeams` so `UpdateTeamInfo` renders its header
  static const uint8_t rgubScoreboardTeamCount[] = {
      0xba, 0x02, 0x00, 0x00, 0x00, 0x89, 0x83, 0x4c, 0x04, 0x00,
      0x00, 0x31, 0xc0, 0x89, 0x93, 0x10, 0x01, 0x00, 0x00,
  };
  uint8_t rgubIncludeSpectatorTeamInTable[] = {0x03};

  uint8_t* pubScoreboardTeamCountMatch =
      CodePatch_FindPattern(g_pubScoreboardConstructor, constructorSymbol->st_size,
                            rgubScoreboardTeamCount, sizeof(rgubScoreboardTeamCount));
  CodePatch_Apply(pubScoreboardTeamCountMatch + 1, rgubIncludeSpectatorTeamInTable,
                  sizeof(rgubIncludeSpectatorTeamInTable));

  Dl_info addSectionInfo;
  const ElfW(Sym)* addSectionSymbol = NULL;
  if (!dladdr1(g_pubScoreboardAddSection, &addSectionInfo, (void**)&addSectionSymbol,
               RTLD_DL_SYMENT) ||
      !addSectionSymbol)
    __builtin_trap();

  // give the spectator section type `2` the team section's columns: retarget its `je` by rel32
  // `0x10b` to the type `1` layout
  static const uint8_t rgubSpectatorLayoutBranch[] = {
      0x83, 0x7c, 0x24, 0x54, 0x02, 0x0f, 0x84, 0x73, 0x04, 0x00, 0x00,
  };
  uint8_t rgubFullLayoutBranchDisplacement[] = {0x0b, 0x01, 0x00, 0x00};

  // the type `1` layout picks section `(team == 2) * 2` for teams other than `1`: store the team
  // itself so spectators get section `3`, and fill the shorter replacement with `nop`s
  static const uint8_t rgubSpectatorSectionNumber[] = {
      0x31, 0xd2, 0x83, 0xfe, 0x02, 0x0f, 0x94, 0xc2, 0x01, 0xd2, 0x89, 0x54, 0x24, 0x28,
  };
  uint8_t rgubPreserveSectionNumber[] = {
      0x89, 0x74, 0x24, 0x28, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
  };

  uint8_t* pubSpectatorLayoutBranchMatch =
      CodePatch_FindPattern(g_pubScoreboardAddSection, addSectionSymbol->st_size,
                            rgubSpectatorLayoutBranch, sizeof(rgubSpectatorLayoutBranch));
  uint8_t* pubSpectatorSectionNumberMatch =
      CodePatch_FindPattern(g_pubScoreboardAddSection, addSectionSymbol->st_size,
                            rgubSpectatorSectionNumber, sizeof(rgubSpectatorSectionNumber));

  uint8_t* pubSpectatorLayoutBranchDisplacement = pubSpectatorLayoutBranchMatch +
                                                  sizeof(rgubSpectatorLayoutBranch) -
                                                  sizeof(rgubFullLayoutBranchDisplacement);
  CodePatch_Apply(pubSpectatorLayoutBranchDisplacement, rgubFullLayoutBranchDisplacement,
                  sizeof(rgubFullLayoutBranchDisplacement));
  CodePatch_Apply(pubSpectatorSectionNumberMatch, rgubPreserveSectionNumber,
                  sizeof(rgubPreserveSectionNumber));

  Dl_info updateColumnInfo;
  const ElfW(Sym)* updateColumnSymbol = NULL;
  if (!dladdr1(g_pubScoreboardUpdateColumnInAllSections, &updateColumnInfo,
               (void**)&updateColumnSymbol, RTLD_DL_SYMENT) ||
      !updateColumnSymbol)
    __builtin_trap();

  // make section `3` receive the same column widths as sections `0`, `1`, and `2`
  static const uint8_t rgubSpectatorColumnUpdateBranch[] = {
      0x84,
      0xdb,
      0x75,
      0x19,
  };
  uint8_t rgubUpdateSpectatorSection[] = {0xeb};

  uint8_t* pubSpectatorColumnUpdateMatch = CodePatch_FindPattern(
      g_pubScoreboardUpdateColumnInAllSections, updateColumnSymbol->st_size,
      rgubSpectatorColumnUpdateBranch, sizeof(rgubSpectatorColumnUpdateBranch));
  CodePatch_Apply(pubSpectatorColumnUpdateMatch + 2, rgubUpdateSpectatorSection,
                  sizeof(rgubUpdateSpectatorSection));

  Dl_info updateTeamInfo;
  const ElfW(Sym)* updateTeamInfoSymbol = NULL;
  if (!dladdr1(g_pubScoreboardUpdateTeamInfo, &updateTeamInfo, (void**)&updateTeamInfoSymbol,
               RTLD_DL_SYMENT) ||
      !updateTeamInfoSymbol)
    __builtin_trap();

  // include spectator team `3` in the original team-count loop
  static const uint8_t rgubSpectatorTeamCountLimit[] = {
      0x8d, 0x4a, 0xff, 0x83, 0xf9, 0x01, 0x77, 0xad,
  };
  uint8_t rgubIncludeSpectatorTeam[] = {0x02};

  uint8_t* pubSpectatorTeamCountLimitMatch =
      CodePatch_FindPattern(g_pubScoreboardUpdateTeamInfo, updateTeamInfoSymbol->st_size,
                            rgubSpectatorTeamCountLimit, sizeof(rgubSpectatorTeamCountLimit));
  CodePatch_Apply(pubSpectatorTeamCountLimitMatch + 5, rgubIncludeSpectatorTeam,
                  sizeof(rgubIncludeSpectatorTeam));
}

static int IsSpectatorScoreboardPlayer(int iPlayerIndex) {
  int iTeam = PlayerState_GetTeam(iPlayerIndex);

  if (iTeam == TEAM_SPECTATOR)
    return 1;

  if (iTeam != TEAM_UNASSIGNED ||
      g_pScoreboardPlayerExtraInfo[iPlayerIndex].teamnumber != TEAM_UNASSIGNED)
    return 0;

  hud_player_info_t info = {0};
  g_enginefuncs.pfnGetPlayerInfo(iPlayerIndex, &info);

  return info.name != NULL;
}

// NOLINTNEXTLINE(readability-identifier-naming)
static void UpdateTeamInfo(void* this) {
  short rgsSpectatorTeams[MAX_PLAYERS + 1];
  unsigned char rgubSpectatorRows[MAX_PLAYERS + 1];

  for (int iPlayerIndex = 1; iPlayerIndex <= MAX_PLAYERS; iPlayerIndex++) {
    rgubSpectatorRows[iPlayerIndex] = IsSpectatorScoreboardPlayer(iPlayerIndex);
    if (!rgubSpectatorRows[iPlayerIndex])
      continue;

    rgsSpectatorTeams[iPlayerIndex] = g_pScoreboardPlayerExtraInfo[iPlayerIndex].teamnumber;
    g_pScoreboardPlayerExtraInfo[iPlayerIndex].teamnumber = TEAM_SPECTATOR;
  }

  g_pfnScoreboardUpdateTeamInfoOriginal(this);

  for (int iPlayerIndex = 1; iPlayerIndex <= MAX_PLAYERS; iPlayerIndex++) {
    if (rgubSpectatorRows[iPlayerIndex])
      g_pScoreboardPlayerExtraInfo[iPlayerIndex].teamnumber = rgsSpectatorTeams[iPlayerIndex];
  }
}

// NOLINTNEXTLINE(readability-identifier-naming)
static void UpdatePlayerInfo(void* this) {
  short rgsSpectatorTeams[MAX_PLAYERS + 1];
  unsigned char rgubSpectatorDead[MAX_PLAYERS + 1];
  unsigned char rgubSpectatorRows[MAX_PLAYERS + 1];

  for (int iPlayerIndex = 1; iPlayerIndex <= MAX_PLAYERS; iPlayerIndex++) {
    rgubSpectatorRows[iPlayerIndex] = IsSpectatorScoreboardPlayer(iPlayerIndex);
    if (!rgubSpectatorRows[iPlayerIndex])
      continue;

    rgsSpectatorTeams[iPlayerIndex] = g_pScoreboardPlayerExtraInfo[iPlayerIndex].teamnumber;
    rgubSpectatorDead[iPlayerIndex] = g_pScoreboardPlayerExtraInfo[iPlayerIndex].dead;
    g_pScoreboardPlayerExtraInfo[iPlayerIndex].teamnumber = TEAM_SPECTATOR;
    g_pScoreboardPlayerExtraInfo[iPlayerIndex].dead = 0;
  }

  g_pfnScoreboardUpdatePlayerInfoOriginal(this);

  for (int iPlayerIndex = 1; iPlayerIndex <= MAX_PLAYERS; iPlayerIndex++) {
    if (rgubSpectatorRows[iPlayerIndex]) {
      g_pScoreboardPlayerExtraInfo[iPlayerIndex].teamnumber = rgsSpectatorTeams[iPlayerIndex];
      g_pScoreboardPlayerExtraInfo[iPlayerIndex].dead = rgubSpectatorDead[iPlayerIndex];
    }
  }
}

// NOLINTNEXTLINE(readability-identifier-naming)
static void UpdatePlayerAvatar(void* this, int playerIndex, void* kv) {
  hud_player_info_t info = {0};
  g_enginefuncs.pfnGetPlayerInfo(playerIndex, &info);

  // the scoreboard only shows avatars steam already has, and steam loads them for players outside
  // the friends list only while it knows the game server, which emulator `cl_auth` modes and
  // `FEATURE_HIDE_SERVER` don't report: request the persona with the avatar once per player, the
  // scoreboard picks it up on a later update
  if (info.m_nSteamID && info.m_nSteamID != g_rgulScoreboardRequestedSteamIds[playerIndex]) {
    ISteamFriends* pFriends = g_pfnSteamFriends();
    CSteamID steamId = {.m_steamid.m_unAll64Bits = info.m_nSteamID};
    pFriends->vtable->RequestUserInformation(pFriends, steamId, false);

    g_rgulScoreboardRequestedSteamIds[playerIndex] = info.m_nSteamID;
  }

  g_pfnScoreboardUpdatePlayerAvatarOriginal(this, playerIndex, kv);
}

static void HookScoreboardSpectatorInfo(void) {
  if (DobbyHook(g_pfnScoreboardUpdatePlayerInfo, UpdatePlayerInfo,
                (void**)&g_pfnScoreboardUpdatePlayerInfoOriginal) != 0)
    __builtin_trap();
}

static void HookScoreboardTeamInfo(void) {
  if (DobbyHook(g_pubScoreboardUpdateTeamInfo, UpdateTeamInfo,
                (void**)&g_pfnScoreboardUpdateTeamInfoOriginal) != 0)
    __builtin_trap();
}

static void HookScoreboardPlayerAvatar(void) {
  if (DobbyHook(g_pfnScoreboardUpdatePlayerAvatar, UpdatePlayerAvatar,
                (void**)&g_pfnScoreboardUpdatePlayerAvatarOriginal) != 0)
    __builtin_trap();
}

void Scoreboard_Initialize(void* pClientModule) {
  // an earlier copy of the library put the hooks in, they lead to this copy's functions
  if (g_pfnScoreboardUpdateTeamInfoOriginal)
    return;

  ResolveScoreboardSymbols(pClientModule);

  HookScoreboardTeamInfo();
  HookScoreboardSpectatorInfo();
  HookScoreboardPlayerAvatar();

  PatchScoreboardSpectatorSection();
}
