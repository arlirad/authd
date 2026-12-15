#pragma once

#include "export.h"

#include <stddef.h>

/* A small YAML subset for Astia configuration files: block mappings and
 * sequences, plain and quoted scalars, comments.  Flow collections
 * ([a, b] / {k: v}), anchors, tags, block scalars (| and >) and
 * multi-document streams are not supported and are reported as errors.
 *
 * The parser owns a copy of the input; every string returned by the
 * accessors points into it and stays valid until yaml_document_free(). */

enum yaml_type {
    YAML_NULL,
    YAML_SCALAR,
    YAML_SEQUENCE,
    YAML_MAPPING,
};

struct yaml_value;

struct yaml_document {
    char*              text;
    struct yaml_value* root;
};

/* Parse `length` bytes of `text`.  Returns 0 on success; on failure returns -1
 * and writes "line N: reason" into `error`. */
ASTIA_UTILS_API int yaml_parse(const char* text, size_t length,
                               struct yaml_document* document, char* error,
                               size_t error_size);

ASTIA_UTILS_API void yaml_document_free(struct yaml_document* document);

ASTIA_UTILS_API const struct yaml_value* yaml_root(const struct yaml_document* document);

ASTIA_UTILS_API enum yaml_type yaml_type_of(const struct yaml_value* value);

/* Scalar text, or NULL for any other node. */
ASTIA_UTILS_API const char* yaml_scalar(const struct yaml_value* value);

/* Value stored under `key`, or NULL when the mapping has no such key. */
ASTIA_UTILS_API const struct yaml_value*
yaml_mapping_get(const struct yaml_value* mapping, const char* key);

/* Iteration over mapping entries: each child carries its key. */
ASTIA_UTILS_API const struct yaml_value*
                            yaml_mapping_first(const struct yaml_value* mapping);
ASTIA_UTILS_API const char* yaml_key(const struct yaml_value* value);
ASTIA_UTILS_API const struct yaml_value* yaml_next(const struct yaml_value* value);

ASTIA_UTILS_API size_t yaml_sequence_count(const struct yaml_value* sequence);
ASTIA_UTILS_API const struct yaml_value*
yaml_sequence_at(const struct yaml_value* sequence, size_t index);
