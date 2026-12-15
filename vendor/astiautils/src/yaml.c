#include <astia/utils/yaml.h>

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

struct yaml_value {
    enum yaml_type     type;
    const char*        key;
    const char*        scalar;
    struct yaml_value* first_child;
    struct yaml_value* last_child;
    struct yaml_value* next_sibling;
};

enum { yaml_max_depth = 32, yaml_max_nodes = 4096 };

struct parser {
    char*  text;
    size_t length;
    size_t position;
    int    line;
    int    depth;
    size_t nodes;
    char*  error;
    size_t error_size;
};

struct line {
    int    indent;
    int    number;
    char*  start;
    char*  end;
    size_t next;
};

static void set_error(struct parser* parser, int line, const char* reason) {
    if (parser->error != NULL && parser->error_size != 0)
        snprintf(parser->error, parser->error_size, "line %d: %s", line, reason);
}

static int is_dash(const struct line* line) {
    return line->start[0] == '-' &&
           (line->start[1] == '\0' || line->start[1] == ' ' || line->start[1] == '\t');
}

/* Next non-blank, non-comment line without consuming it.  Returns 1 for a
 * line, 0 at end of input and -1 on an error (which is reported). */
static int peek_line(struct parser* parser, struct line* out) {
    size_t at     = parser->position;
    int    number = parser->line;

    for (;;) {
        if (at >= parser->length) {
            out->start = NULL;

            return 0;
        }

        size_t end = at;

        while (end < parser->length && parser->text[end] != '\n') {
            ++end;
        }

        size_t trimmed = end;

        if (trimmed > at && parser->text[trimmed - 1] == '\r')
            --trimmed;

        size_t cursor = at;
        int    indent = 0;

        while (cursor < trimmed && parser->text[cursor] == ' ') {
            ++cursor;
            ++indent;
        }

        if (cursor < trimmed && parser->text[cursor] == '\t') {
            set_error(parser, number + 1, "tab indentation is not supported");

            return -1;
        }

        if (cursor == trimmed || parser->text[cursor] == '#') {
            at = end < parser->length ? end + 1 : parser->length;

            ++number;

            continue;
        }

        out->indent = indent;
        out->number = number + 1;
        out->start  = parser->text + cursor;
        out->end    = parser->text + trimmed;
        out->next   = end < parser->length ? end + 1 : parser->length;

        return 1;
    }
}

static void consume(struct parser* parser, struct line* line) {
    *line->end       = '\0';
    parser->position = line->next;
    parser->line     = line->number;
}

static void strip_comment(char* text) {
    int quote = 0;

    for (char* cursor = text; *cursor != '\0'; ++cursor) {
        if (quote != 0) {
            if (*cursor == quote)
                quote = 0;

            continue;
        }

        if (*cursor == '\'' || *cursor == '"') {
            quote = *cursor;

            continue;
        }

        if (*cursor == '#' &&
            (cursor == text || cursor[-1] == ' ' || cursor[-1] == '\t')) {
            *cursor = '\0';

            return;
        }
    }
}

static char* trim_left(char* text) {
    while (*text == ' ' || *text == '\t') {
        ++text;
    }

    return text;
}

static void trim_right(char* text) {
    size_t length = strlen(text);

    while (length > 0 && (text[length - 1] == ' ' || text[length - 1] == '\t' ||
                          text[length - 1] == '\r')) {
        text[--length] = '\0';
    }
}

/* Trim and resolve quotes in place.  Returns NULL for an unterminated quote. */
static char* scalar(char* text) {
    trim_right(text);

    text = trim_left(text);

    if (*text != '\'' && *text != '"')
        return text;

    const char quote  = *text;
    size_t     length = strlen(text);

    if (length < 2 || text[length - 1] != quote)
        return NULL;

    char*       end = text + length - 1;
    char*       out = text;
    const char* in  = text + 1;

    while (in < end) {
        if (quote == '"' && *in == '\\' && in + 1 < end) {
            ++in;

            const char escaped = *in++;

            *out++ = escaped == 'n'   ? '\n'
                     : escaped == 't' ? '\t'
                     : escaped == 'r' ? '\r'
                                      : escaped;
        }
        else if (quote == '\'' && *in == '\'' && in + 1 < end && in[1] == '\'') {
            *out++ = '\'';
            in += 2;
        }
        else {
            *out++ = *in++;
        }
    }

    *out = '\0';

    return text;
}

/* First ':' that separates a key from a value (followed by blank or end),
 * outside quotes. */
static char* find_separator(char* text) {
    int quote = 0;

    for (char* cursor = text; *cursor != '\0'; ++cursor) {
        if (quote != 0) {
            if (*cursor == quote)
                quote = 0;

            continue;
        }

        if (*cursor == '\'' || *cursor == '"') {
            quote = *cursor;

            continue;
        }

        if (*cursor == ':' &&
            (cursor[1] == '\0' || cursor[1] == ' ' || cursor[1] == '\t'))
            return cursor;
    }

    return NULL;
}

static struct yaml_value* new_value(struct parser* parser, enum yaml_type type) {
    if (parser->nodes == yaml_max_nodes) {
        set_error(parser, parser->line + 1, "document has too many values");

        return NULL;
    }

    struct yaml_value* value = calloc(1, sizeof *value);
    if (value == NULL) {
        set_error(parser, parser->line + 1, "out of memory");

        return NULL;
    }

    value->type = type;

    ++parser->nodes;

    return value;
}

static void append(struct yaml_value* parent, struct yaml_value* child) {
    if (parent->last_child == NULL)
        parent->first_child = child;
    else
        parent->last_child->next_sibling = child;

    parent->last_child = child;
}

static struct yaml_value* parse_block(struct parser* parser, int minimum);

static int parse_entry(struct parser* parser, struct yaml_value* mapping, char* text,
                       int indent) {
    char* colon = find_separator(text);
    if (colon == NULL) {
        set_error(parser, parser->line, "expected 'key: value'");

        return -1;
    }

    *colon = '\0';

    char* key = scalar(text);

    if (key == NULL || key[0] == '\0') {
        set_error(parser, parser->line, "invalid key");

        return -1;
    }

    char* rest = trim_left(colon + 1);

    if (*rest == '[' || *rest == '{') {
        set_error(parser, parser->line, "flow collections are not supported");

        return -1;
    }

    struct yaml_value* value = NULL;

    if (*rest == '\0') {
        struct line next;

        const int peeked = peek_line(parser, &next);

        if (peeked < 0)
            return -1;

        if (peeked && (next.indent > indent || (next.indent == indent && is_dash(&next))))
            value = parse_block(parser, next.indent);

        if (value == NULL)
            value = new_value(parser, YAML_NULL);
    }
    else {
        char* resolved = scalar(rest);
        if (resolved == NULL) {
            set_error(parser, parser->line, "unterminated quote");

            return -1;
        }

        value = new_value(parser, YAML_SCALAR);
        if (value != NULL)
            value->scalar = resolved;
    }

    if (value == NULL)
        return -1;

    value->key = key;

    append(mapping, value);

    return 0;
}

static struct yaml_value* parse_mapping(struct parser* parser, int indent, char* first) {
    struct yaml_value* mapping = new_value(parser, YAML_MAPPING);
    if (mapping == NULL)
        return NULL;

    char* text = first;

    for (;;) {
        if (text == NULL) {
            struct line line;

            const int peeked = peek_line(parser, &line);

            if (peeked < 0)
                return NULL;

            if (peeked == 0 || line.indent != indent || is_dash(&line))
                break;

            consume(parser, &line);
            strip_comment(line.start);

            text = line.start;
        }

        if (parse_entry(parser, mapping, text, indent) != 0)
            return NULL;

        text = NULL;
    }

    return mapping;
}

static struct yaml_value* parse_sequence(struct parser* parser, int indent, char* first) {
    struct yaml_value* sequence = new_value(parser, YAML_SEQUENCE);
    if (sequence == NULL)
        return NULL;

    char* text = first;

    for (;;) {
        if (text == NULL) {
            struct line line;

            const int peeked = peek_line(parser, &line);

            if (peeked < 0)
                return NULL;

            if (peeked == 0 || line.indent != indent || !is_dash(&line))
                break;

            consume(parser, &line);
            strip_comment(line.start);

            text = line.start;
        }

        char* item  = text + 1;
        char* begin = item;

        while (*item == ' ' || *item == '\t') {
            ++item;
        }

        const int item_indent = indent + 1 + (int) (item - begin);

        if (*item == '\0') {
            struct yaml_value* value = parse_block(parser, indent + 1);
            if (value == NULL)
                value = new_value(parser, YAML_NULL);

            if (value == NULL)
                return NULL;

            append(sequence, value);
        }
        else if (find_separator(item) != NULL) {
            struct yaml_value* mapping = new_value(parser, YAML_MAPPING);

            if (mapping == NULL || parse_entry(parser, mapping, item, item_indent) != 0)
                return NULL;

            for (;;) {
                struct line line;

                const int peeked = peek_line(parser, &line);

                if (peeked < 0)
                    return NULL;

                if (peeked == 0 || line.indent <= indent || is_dash(&line))
                    break;

                if (line.indent != item_indent) {
                    set_error(parser, line.number, "inconsistent indentation");

                    return NULL;
                }

                consume(parser, &line);
                strip_comment(line.start);

                if (parse_entry(parser, mapping, line.start, item_indent) != 0)
                    return NULL;
            }

            append(sequence, mapping);
        }
        else {
            if (*item == '[' || *item == '{') {
                set_error(parser, parser->line, "flow collections are not supported");

                return NULL;
            }

            char* resolved = scalar(item);
            if (resolved == NULL) {
                set_error(parser, parser->line, "unterminated quote");

                return NULL;
            }

            struct yaml_value* value = new_value(parser, YAML_SCALAR);
            if (value == NULL)
                return NULL;

            value->scalar = resolved;

            append(sequence, value);
        }

        text = NULL;
    }

    return sequence;
}

static struct yaml_value* parse_block(struct parser* parser, int minimum) {
    if (parser->depth == yaml_max_depth) {
        set_error(parser, parser->line + 1, "document nests too deeply");

        return NULL;
    }

    struct line line;

    const int peeked = peek_line(parser, &line);

    if (peeked <= 0)
        return NULL;

    if (line.indent < minimum)
        return NULL;

    consume(parser, &line);
    strip_comment(line.start);

    ++parser->depth;

    struct yaml_value* value = NULL;

    if (is_dash(&line)) {
        value = parse_sequence(parser, line.indent, line.start);
    }
    else if (find_separator(line.start) != NULL) {
        value = parse_mapping(parser, line.indent, line.start);
    }
    else {
        char* resolved = scalar(line.start);
        if (resolved == NULL) {
            set_error(parser, line.number, "unterminated quote");

            --parser->depth;

            return NULL;
        }

        value = new_value(parser, YAML_SCALAR);
        if (value != NULL)
            value->scalar = resolved;
    }

    --parser->depth;

    return value;
}

static void free_values(struct yaml_value* value) {
    while (value != NULL) {
        struct yaml_value* next = value->next_sibling;

        free_values(value->first_child);
        free(value);

        value = next;
    }
}

int yaml_parse(const char* text, size_t length, struct yaml_document* document,
               char* error, size_t error_size) {
    if (text == NULL || document == NULL)
        return -1;

    document->text = NULL;
    document->root = NULL;

    if (error != NULL && error_size != 0)
        error[0] = '\0';

    char* copy = malloc(length + 1);
    if (copy == NULL) {
        if (error != NULL && error_size != 0)
            snprintf(error, error_size, "out of memory");

        return -1;
    }

    memcpy(copy, text, length);

    copy[length] = '\0';

    struct parser parser = {0};

    parser.text       = copy;
    parser.length     = length;
    parser.error      = error;
    parser.error_size = error_size;

    struct yaml_value* root = parse_block(&parser, 0);

    if (error == NULL || error[0] == '\0') {
        struct line trailing;

        const int peeked = peek_line(&parser, &trailing);

        if (peeked < 0 || peeked != 0) {
            if (peeked > 0)
                set_error(&parser, trailing.number, "unexpected content");
        }
    }

    if (error != NULL && error_size != 0 && error[0] != '\0') {
        free_values(root);
        free(copy);

        return -1;
    }

    document->text = copy;
    document->root = root;

    return 0;
}

void yaml_document_free(struct yaml_document* document) {
    if (document == NULL)
        return;

    free_values(document->root);
    free(document->text);

    document->root = NULL;
    document->text = NULL;
}

const struct yaml_value* yaml_root(const struct yaml_document* document) {
    return document == NULL ? NULL : document->root;
}

enum yaml_type yaml_type_of(const struct yaml_value* value) {
    return value == NULL ? YAML_NULL : value->type;
}

const char* yaml_scalar(const struct yaml_value* value) {
    return value != NULL && value->type == YAML_SCALAR ? value->scalar : NULL;
}

const struct yaml_value* yaml_mapping_get(const struct yaml_value* mapping,
                                          const char*              key) {
    if (mapping == NULL || key == NULL || mapping->type != YAML_MAPPING)
        return NULL;

    for (const struct yaml_value* entry = mapping->first_child; entry != NULL;
         entry                          = entry->next_sibling) {
        if (entry->key != NULL && strcmp(entry->key, key) == 0)
            return entry;
    }

    return NULL;
}

const struct yaml_value* yaml_mapping_first(const struct yaml_value* mapping) {
    return mapping != NULL && mapping->type == YAML_MAPPING ? mapping->first_child : NULL;
}

const char* yaml_key(const struct yaml_value* value) {
    return value == NULL ? NULL : value->key;
}

const struct yaml_value* yaml_next(const struct yaml_value* value) {
    return value == NULL ? NULL : value->next_sibling;
}

size_t yaml_sequence_count(const struct yaml_value* sequence) {
    if (sequence == NULL || sequence->type != YAML_SEQUENCE)
        return 0;

    size_t count = 0;

    for (const struct yaml_value* item = sequence->first_child; item != NULL;
         item                          = item->next_sibling) {
        ++count;
    }

    return count;
}

const struct yaml_value* yaml_sequence_at(const struct yaml_value* sequence,
                                          size_t                   index) {
    if (sequence == NULL || sequence->type != YAML_SEQUENCE)
        return NULL;

    const struct yaml_value* item = sequence->first_child;

    while (item != NULL && index != 0) {
        item = item->next_sibling;

        --index;
    }

    return item;
}
