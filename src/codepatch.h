#pragma once

#include <stddef.h>
#include <stdint.h>

void CodePatch_Apply(uint8_t* pubTarget, uint8_t* pubPatch, size_t nPatchSize);
uint8_t* CodePatch_FindPattern(uint8_t* pubCode, size_t nCodeSize, const uint8_t* pubPattern,
                               size_t nPatternSize);
