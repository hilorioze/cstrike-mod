#include <stdlib.h>
#include <string.h>

#include "goldsrc/abi.h"

static byte* g_pVisibility;
static size_t g_nVisibilityCapacity;

// `Mod_LeafPVS` decompresses into a static buffer for 8192 leafs, and on bigger maps the rest
// overwrites `gPVS` behind it, so the next call returns a pointer into nowhere
// NOLINTNEXTLINE(readability-identifier-naming)
__attribute__((visibility("default"))) byte* Mod_LeafPVS(mleaf_t* leaf, model_t* model);

// NOLINTNEXTLINE(readability-identifier-naming)
byte* Mod_LeafPVS(mleaf_t* leaf, model_t* model) {
  // the world's `numleafs` is the map's `visleafs` as is, negative ones included
  size_t nRowLength = model->numleafs > 0 ? ((size_t)model->numleafs + 7) >> 3 : 0;
  if (nRowLength > g_nVisibilityCapacity) {
    g_pVisibility = realloc(g_pVisibility, nRowLength);
    g_nVisibilityCapacity = nRowLength;
  }

  const byte* pCompressed = leaf->compressed_vis;
  if (leaf == model->leafs || !pCompressed) {  // the outside and maps without vis see everything
    memset(g_pVisibility, 0xff, nRowLength);

    return g_pVisibility;
  }

  for (size_t nLength = 0; nLength < nRowLength;) {
    if (*pCompressed) {
      g_pVisibility[nLength++] = *pCompressed++;

      continue;
    }

    size_t nZeros = pCompressed[1];  // a zero byte is followed by how many of them it stands for
    if (nZeros > nRowLength - nLength)
      nZeros = nRowLength - nLength;

    memset(g_pVisibility + nLength, 0, nZeros);
    nLength += nZeros;
    pCompressed += 2;
  }

  return g_pVisibility;
}
