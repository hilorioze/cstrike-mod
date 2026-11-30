#define _GNU_SOURCE  // NOLINT(bugprone-reserved-identifier,cert-dcl37-c,cert-dcl51-cpp)

#include <dlfcn.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "goldsrc/abi.h"
#include "loader.h"

enum {
  // `GL_LoadTexture2` stops the game when it needs a new slot with this many in use
  TEXTURE_LIMIT = MAX_GLTEXTURES - 1,

  // `GL_LoadTexture2` stores this many characters of an identifier but looks textures up by the
  // whole one
  IDENTIFIER_LENGTH = sizeof(((gltexture_t*)0)->identifier) - 1,
  IDENTIFIER_HASH_DIGITS = 8,
  IDENTIFIER_PREFIX_LENGTH = IDENTIFIER_LENGTH - IDENTIFIER_HASH_DIGITS,
};

// NOLINTBEGIN(readability-identifier-naming)
static int (*g_pfnGL_LoadTexture2Original)(char* identifier, int textureType, int width, int height,
                                           unsigned char* data, int mipmap, int iType,
                                           unsigned char* pPal, int filter);
static void (*g_pfnGL_UnloadTextureOriginal)(char* identifier);
// NOLINTEND(readability-identifier-naming)

static gltexture_t* g_pTextures;
static int* g_piNumTextures;
static model_t* g_pModels;
static int* g_piNumModels;

static void ResolveEngine(void* pCaller) {
  Dl_info info;
  dladdr(pCaller, &info);
  void* pEngine = dlopen(info.dli_fname, RTLD_NOW | RTLD_NOLOAD);

  g_pfnGL_LoadTexture2Original = RealDlsym(pEngine, "GL_LoadTexture2");
  g_pfnGL_UnloadTextureOriginal = RealDlsym(pEngine, "GL_UnloadTexture");
  g_pTextures = RealDlsym(pEngine, "gltextures");
  g_piNumTextures = RealDlsym(pEngine, "numgltextures");
  g_pModels = RealDlsym(pEngine, "mod_known");
  g_piNumModels = RealDlsym(pEngine, "mod_numknown");
}

static bool HasFreeTexture(void) {
  for (int i = 0; i < *g_piNumTextures; i++) {
    if (g_pTextures[i].servercount < 0)
      return true;
  }

  return false;
}

// fnv-1a
static uint32_t HashIdentifier(const char* pszIdentifier) {
  uint32_t unHash = 2166136261U;
  for (; *pszIdentifier; pszIdentifier++)
    unHash = (unHash ^ (uint8_t)*pszIdentifier) * 16777619U;

  return unHash;
}

// a truncated identifier never matches the full one again, so every reload of a model whose cache
// was evicted takes new slots; keep the beginning and replace the rest with a hash of the whole
// identifier
static char* FitIdentifier(char* pszIdentifier, char pszFitted[IDENTIFIER_LENGTH + 1]) {
  if (strlen(pszIdentifier) <= IDENTIFIER_LENGTH)
    return pszIdentifier;

  snprintf(pszFitted, IDENTIFIER_LENGTH + 1, "%.*s%08x", IDENTIFIER_PREFIX_LENGTH, pszIdentifier,
           HashIdentifier(pszIdentifier));

  return pszFitted;
}

// studio textures are named `<model><texture>`, sprite frames `<model>_<frame>`
static bool IsModelTexture(const model_t* pModel, const char* pszIdentifier) {
  size_t nLength = strlen(pModel->name);
  if (nLength > IDENTIFIER_PREFIX_LENGTH)  // the hash replaced the rest of the model name
    return strncmp(pszIdentifier, pModel->name, IDENTIFIER_PREFIX_LENGTH) == 0;

  if (strncmp(pszIdentifier, pModel->name, nLength) != 0)
    return false;

  const char* pszSuffix = pszIdentifier + nLength;
  if (pModel->type == mod_studio)
    return true;

  if (*pszSuffix != '_')
    return false;

  size_t nDigits = strspn(pszSuffix + 1, "0123456789");

  return nDigits && !pszSuffix[1 + nDigits];
}

// models of earlier servers stay in `mod_known` as unreferenced, and once their cache is gone
// nothing points at their textures anymore: `Mod_LoadModel` reloads them from disk with new
// textures if they're needed again
static void FreeOrphanedTextures(void) {
  for (int i = 0; i < *g_piNumModels; i++) {
    model_t* pModel = &g_pModels[i];
    if ((pModel->type != mod_studio && pModel->type != mod_sprite) ||
        pModel->needload != NL_UNREFERENCED || pModel->cache.data)
      continue;

    for (int iTexture = 0; iTexture < *g_piNumTextures; iTexture++) {
      if (g_pTextures[iTexture].servercount >= 0 &&
          IsModelTexture(pModel, g_pTextures[iTexture].identifier))
        g_pfnGL_UnloadTextureOriginal(g_pTextures[iTexture].identifier);
    }
  }
}

// the engine never frees the textures of models from earlier servers, so after a few server
// switches the table fills up and `GL_LoadTexture2` stops the game with `MAX_GLTEXTURES`
// NOLINTBEGIN(readability-identifier-naming)
__attribute__((visibility("default"))) int GL_LoadTexture2(char* identifier, int textureType,
                                                           int width, int height,
                                                           unsigned char* data, int mipmap,
                                                           int iType, unsigned char* pPal,
                                                           int filter);
// NOLINTEND(readability-identifier-naming)

// NOLINTBEGIN(readability-identifier-naming)
int GL_LoadTexture2(char* identifier, int textureType, int width, int height, unsigned char* data,
                    int mipmap, int iType, unsigned char* pPal, int filter) {
  if (!g_pfnGL_LoadTexture2Original)
    ResolveEngine(__builtin_return_address(0));

  if (*g_piNumTextures >= TEXTURE_LIMIT && !HasFreeTexture())
    FreeOrphanedTextures();

  char szFitted[IDENTIFIER_LENGTH + 1];

  return g_pfnGL_LoadTexture2Original(FitIdentifier(identifier, szFitted), textureType, width,
                                      height, data, mipmap, iType, pPal, filter);
}
// NOLINTEND(readability-identifier-naming)

// `Mod_UnloadSpriteTextures` unloads sprite frames by their full identifiers
// NOLINTNEXTLINE(readability-identifier-naming)
__attribute__((visibility("default"))) void GL_UnloadTexture(char* identifier);

// NOLINTNEXTLINE(readability-identifier-naming)
void GL_UnloadTexture(char* identifier) {
  if (!g_pfnGL_UnloadTextureOriginal)
    ResolveEngine(__builtin_return_address(0));

  char szFitted[IDENTIFIER_LENGTH + 1];
  g_pfnGL_UnloadTextureOriginal(FitIdentifier(identifier, szFitted));
}
