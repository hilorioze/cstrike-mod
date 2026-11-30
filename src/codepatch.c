#include <dobby.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "codepatch.h"

void CodePatch_Apply(uint8_t* pubTarget, uint8_t* pubPatch, size_t nPatchSize) {
  if (DobbyCodePatch(pubTarget, pubPatch, nPatchSize) != 0)
    __builtin_trap();

  if (memcmp(pubTarget, pubPatch, nPatchSize) != 0)
    __builtin_trap();
}

uint8_t* CodePatch_FindPattern(uint8_t* pubCode, size_t nCodeSize, const uint8_t* pubPattern,
                               size_t nPatternSize) {
  if (nCodeSize < nPatternSize)
    __builtin_trap();

  for (size_t nOffset = 0; nOffset <= nCodeSize - nPatternSize; nOffset++) {
    if (memcmp(pubCode + nOffset, pubPattern, nPatternSize) == 0)
      return pubCode + nOffset;
  }

  __builtin_trap();
}
