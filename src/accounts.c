#include "accounts.h"

#include <sys/stat.h>

#include <dirent.h>
#include <errno.h>
#include <sqlite3.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

enum {
    authd_account_line_max = 512,
    authd_account_text_max = 64 * 1024,
    authd_account_busy_ms  = 1000,
    authd_account_min_id   = 1000,
};

static int fail(char* error, size_t error_size, const char* format, ...) {
    if (error != NULL && error_size != 0) {
        va_list arguments;

        va_start(arguments, format);
        vsnprintf(error, error_size, format, arguments);
        va_end(arguments);
    }

    return -1;
}

static int name_ok(const char* name) {
    if (name == NULL || name[0] == '\0' || strlen(name) >= authd_name_max)
        return 0;

    for (const char* cursor = name; *cursor != '\0'; ++cursor) {
        const char character = *cursor;

        if (!((character >= 'a' && character <= 'z') ||
              (character >= 'A' && character <= 'Z') ||
              (character >= '0' && character <= '9') || character == '_' ||
              character == '-' || character == '.'))
            return 0;
    }

    return 1;
}

static const char schema[] = "CREATE TABLE IF NOT EXISTS users ("
                             "  name  TEXT PRIMARY KEY,"
                             "  uid   INTEGER NOT NULL UNIQUE,"
                             "  gid   INTEGER NOT NULL,"
                             "  gecos TEXT NOT NULL DEFAULT '',"
                             "  home  TEXT NOT NULL,"
                             "  shell TEXT NOT NULL"
                             ");"
                             "CREATE TABLE IF NOT EXISTS groups ("
                             "  name TEXT PRIMARY KEY,"
                             "  gid  INTEGER NOT NULL UNIQUE"
                             ");"
                             "CREATE TABLE IF NOT EXISTS members ("
                             "  group_name TEXT NOT NULL,"
                             "  user_name  TEXT NOT NULL,"
                             "  PRIMARY KEY (group_name, user_name)"
                             ");"
                             "PRAGMA user_version = 1;";

/// Creates the directory that holds `path`, so the daemon owns its state.
static void ensure_parent(const char* path) {
    char parent[authd_path_max];

    if (snprintf(parent, sizeof parent, "%s", path) >= (int) sizeof parent)
        return;

    char* slash = strrchr(parent, '/');

    if (slash == NULL || slash == parent)
        return;

    *slash = '\0';

    for (char* cursor = parent + 1; *cursor != '\0'; ++cursor) {
        if (*cursor != '/')
            continue;

        *cursor = '\0';

        (void) mkdir(parent, 0755);

        *cursor = '/';
    }

    (void) mkdir(parent, 0755);
}

static int open_database(const char* path, sqlite3** database) {
    ensure_parent(path);

    if (sqlite3_open_v2(path, database, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE,
                        NULL) != SQLITE_OK) {
        sqlite3_close(*database);

        *database = NULL;

        return -1;
    }

    sqlite3_busy_timeout(*database, authd_account_busy_ms);

    if (sqlite3_exec(*database, schema, NULL, NULL, NULL) != SQLITE_OK) {
        sqlite3_close(*database);

        *database = NULL;

        return -1;
    }

    (void) chmod(path, 0600);

    return 0;
}

static int statement(sqlite3* database, sqlite3_stmt** out, const char* sql) {
    return sqlite3_prepare_v2(database, sql, -1, out, NULL) == SQLITE_OK ? 0 : -1;
}

static void bind_text(sqlite3_stmt* statement, int index, const char* text) {
    sqlite3_bind_text(statement, index, text, -1, SQLITE_TRANSIENT);
}

/// Highest value of `column` in `table`, at least the account floor.
static unsigned next_id(sqlite3* database, const char* sql) {
    sqlite3_stmt* query = NULL;

    if (statement(database, &query, sql) != 0)
        return authd_account_min_id;

    unsigned value = authd_account_min_id;

    if (sqlite3_step(query) == SQLITE_ROW) {
        const int found = sqlite3_column_int(query, 0) + 1;

        value =
            found < (int) authd_account_min_id ? authd_account_min_id : (unsigned) found;
    }

    sqlite3_finalize(query);

    return value;
}

static int exists(sqlite3* database, const char* sql, const char* name) {
    sqlite3_stmt* query = NULL;

    if (statement(database, &query, sql) != 0)
        return -1;

    bind_text(query, 1, name);

    const int found = sqlite3_step(query) == SQLITE_ROW;

    sqlite3_finalize(query);

    return found;
}

static int load_file(const char* path, char** text) {
    *text = NULL;

    FILE* file = fopen(path, "r");
    if (file == NULL)
        return errno == ENOENT ? 0 : -1;

    char* buffer = (char*) malloc(authd_account_text_max);
    if (buffer == NULL) {
        fclose(file);

        return -1;
    }

    const size_t got = fread(buffer, 1, authd_account_text_max - 1, file);

    fclose(file);

    buffer[got] = '\0';
    *text       = buffer;

    return 1;
}

static int write_file(const char* path, const char* text) {
    char temporary[authd_path_max + 16];

    if (snprintf(temporary, sizeof temporary, "%s.tmp.%d", path, (int) getpid()) >=
        (int) sizeof temporary)
        return -1;

    FILE* file = fopen(temporary, "w");
    if (file == NULL)
        return -1;

    const size_t length = strlen(text);
    int          status = fwrite(text, 1, length, file) == length ? 0 : -1;

    if (fclose(file) != 0)
        status = -1;

    if (status == 0 && rename(temporary, path) != 0)
        status = -1;

    if (status != 0)
        remove(temporary);

    return status;
}

/// Imports /etc/passwd and /etc/group once, when the database is empty, so the
/// first change keeps the accounts the system already has.
static int import_files(sqlite3* database, const struct authd_config* config) {
    sqlite3_stmt* count = NULL;

    if (statement(database, &count, "SELECT COUNT(*) FROM users") != 0)
        return -1;

    const int users =
        sqlite3_step(count) == SQLITE_ROW ? sqlite3_column_int(count, 0) : 0;

    sqlite3_finalize(count);

    if (users != 0)
        return 0;

    char* text = NULL;

    if (load_file(config->passwd_file, &text) < 0)
        return -1;

    sqlite3_exec(database, "BEGIN IMMEDIATE", NULL, NULL, NULL);

    for (char* line = text; line != NULL && *line != '\0';) {
        char* newline = strchr(line, '\n');
        if (newline != NULL)
            *newline = '\0';

        char     name[authd_name_max]  = {0};
        char     gecos[authd_name_max] = {0};
        char     home[authd_path_max]  = {0};
        char     shell[authd_path_max] = {0};
        unsigned uid                   = 0;
        unsigned gid                   = 0;

        if (sscanf(line, "%63[^:]:%*[^:]:%u:%u:%63[^:]:%255[^:]:%255s", name, &uid, &gid,
                   gecos, home, shell) >= 4) {
            sqlite3_stmt* insert = NULL;

            if (statement(
                    database, &insert,
                    "INSERT OR IGNORE INTO users"
                    "(name, uid, gid, gecos, home, shell) VALUES(?1,?2,?3,?4,?5,?6)") ==
                0) {
                bind_text(insert, 1, name);
                sqlite3_bind_int64(insert, 2, uid);
                sqlite3_bind_int64(insert, 3, gid);
                bind_text(insert, 4, gecos);
                bind_text(insert, 5, home);
                bind_text(insert, 6, shell);
                (void) sqlite3_step(insert);
                sqlite3_finalize(insert);
            }
        }

        line = newline != NULL ? newline + 1 : NULL;
    }

    if (text != NULL)
        free(text);

    text = NULL;

    if (load_file(config->group_file, &text) < 0) {
        sqlite3_exec(database, "ROLLBACK", NULL, NULL, NULL);

        return -1;
    }

    for (char* line = text; line != NULL && *line != '\0';) {
        char* newline = strchr(line, '\n');
        if (newline != NULL)
            *newline = '\0';

        char     name[authd_name_max] = {0};
        unsigned gid                  = 0;

        if (sscanf(line, "%63[^:]:%*[^:]:%u", name, &gid) == 2) {
            sqlite3_stmt* insert = NULL;

            if (statement(database, &insert,
                          "INSERT OR IGNORE INTO groups(name, gid) VALUES(?1,?2)") == 0) {
                bind_text(insert, 1, name);
                sqlite3_bind_int64(insert, 2, gid);
                (void) sqlite3_step(insert);
                sqlite3_finalize(insert);
            }

            char* members = strchr(line, ':');

            if (members != NULL && (members = strchr(members + 1, ':')) != NULL &&
                (members = strchr(members + 1, ':')) != NULL) {
                ++members;

                while (*members != '\0') {
                    char* comma = strchr(members, ',');
                    if (comma != NULL)
                        *comma = '\0';

                    sqlite3_stmt* join = NULL;

                    if (*members != '\0' &&
                        statement(database, &join,
                                  "INSERT OR IGNORE INTO members(group_name, user_name)"
                                  "VALUES(?1,?2)") == 0) {
                        bind_text(join, 1, name);
                        bind_text(join, 2, members);
                        (void) sqlite3_step(join);
                        sqlite3_finalize(join);
                    }

                    if (comma == NULL)
                        break;

                    members = comma + 1;
                }
            }
        }

        line = newline != NULL ? newline + 1 : NULL;
    }

    if (text != NULL)
        free(text);

    sqlite3_exec(database, "COMMIT", NULL, NULL, NULL);

    return 0;
}

static int open_store(const struct authd_config* config, sqlite3** database, char* error,
                      size_t error_size) {
    if (config == NULL || config->account_store[0] == '\0')
        return fail(error, error_size, "no account store");

    if (open_database(config->account_store, database) != 0)
        return fail(error, error_size, "%s: cannot open the account store",
                    config->account_store);

    if (import_files(*database, config) != 0) {
        sqlite3_close(*database);

        *database = NULL;

        return fail(error, error_size, "cannot import the account files");
    }

    return 0;
}

int authd_account_sync(const struct authd_config* config, char* error,
                       size_t error_size) {
    sqlite3* database = NULL;

    if (open_store(config, &database, error, error_size) != 0)
        return -1;

    int status = 0;

    // passwd: name:x:uid:gid:gecos:home:shell
    if (status == 0) {
        sqlite3_stmt* query = NULL;

        if (statement(database, &query,
                      "SELECT name, uid, gid, gecos, home, shell FROM users "
                      "ORDER BY uid") != 0) {
            status = -1;
        }
        else {
            char* text = (char*) malloc(authd_account_text_max);

            size_t used = 0;

            if (text == NULL)
                status = -1;

            while (status == 0 && sqlite3_step(query) == SQLITE_ROW) {
                const int written = snprintf(
                    text + used, authd_account_text_max - used, "%s:x:%d:%d:%s:%s:%s\n",
                    (const char*) sqlite3_column_text(query, 0),
                    sqlite3_column_int(query, 1), sqlite3_column_int(query, 2),
                    (const char*) sqlite3_column_text(query, 3),
                    (const char*) sqlite3_column_text(query, 4),
                    (const char*) sqlite3_column_text(query, 5));

                if (written < 0 || (size_t) written >= authd_account_text_max - used)
                    status = -1;
                else
                    used += (size_t) written;
            }

            sqlite3_finalize(query);

            if (status == 0)
                status = write_file(config->passwd_file, text);

            free(text);
        }
    }

    // group: name:x:gid:member,member
    if (status == 0) {
        sqlite3_stmt* query = NULL;

        if (statement(database, &query,
                      "SELECT g.name, g.gid,"
                      "  (SELECT group_concat(m.user_name, ',') FROM ("
                      "     SELECT user_name FROM members WHERE group_name = g.name"
                      "     ORDER BY rowid) m)"
                      " FROM groups g ORDER BY g.gid") != 0) {
            status = -1;
        }
        else {
            char* text = (char*) malloc(authd_account_text_max);

            size_t used = 0;

            if (text == NULL)
                status = -1;

            while (status == 0 && sqlite3_step(query) == SQLITE_ROW) {
                const char* members = (const char*) sqlite3_column_text(query, 2);

                const int written = snprintf(
                    text + used, authd_account_text_max - used, "%s:x:%d:%s\n",
                    (const char*) sqlite3_column_text(query, 0),
                    sqlite3_column_int(query, 1), members != NULL ? members : "");

                if (written < 0 || (size_t) written >= authd_account_text_max - used)
                    status = -1;
                else
                    used += (size_t) written;
            }

            sqlite3_finalize(query);

            if (status == 0)
                status = write_file(config->group_file, text);

            free(text);
        }
    }

    sqlite3_close(database);

    if (status != 0)
        return fail(error, error_size, "cannot write the account mirror");

    return 0;
}

int authd_account_create(const struct authd_config*          config,
                         const struct authd_account_request* request, unsigned* uid,
                         unsigned* gid, char* error, size_t error_size) {
    if (request == NULL || !name_ok(request->name))
        return fail(error, error_size, "bad account name");

    sqlite3* database = NULL;

    if (open_store(config, &database, error, error_size) != 0)
        return -1;

    const int existing =
        exists(database, "SELECT 1 FROM users WHERE name = ?1", request->name);
    if (existing != 0) {
        sqlite3_close(database);

        return fail(error, error_size, "%s: the account exists", request->name);
    }

    const unsigned assigned_uid =
        request->uid != 0
            ? request->uid
            : next_id(database, "SELECT MAX(uid) FROM users WHERE uid >= 1000");

    unsigned assigned_gid = request->gid;

    if (assigned_gid == 0) {
        const int group_exists =
            exists(database, "SELECT 1 FROM groups WHERE name = ?1", request->name);
        if (group_exists == 1) {
            sqlite3_stmt* query = NULL;

            if (statement(database, &query, "SELECT gid FROM groups WHERE name = ?1") ==
                0) {
                bind_text(query, 1, request->name);

                if (sqlite3_step(query) == SQLITE_ROW)
                    assigned_gid = (unsigned) sqlite3_column_int(query, 0);

                sqlite3_finalize(query);
            }
        }
        else {
            assigned_gid =
                next_id(database, "SELECT MAX(gid) FROM groups WHERE gid >= 1000");

            sqlite3_stmt* insert = NULL;

            if (statement(database, &insert,
                          "INSERT INTO groups(name, gid) VALUES(?1,?2)") == 0) {
                bind_text(insert, 1, request->name);
                sqlite3_bind_int64(insert, 2, assigned_gid);
                (void) sqlite3_step(insert);
                sqlite3_finalize(insert);
            }
        }
    }

    char home[authd_path_max];

    const char* shell = request->shell;

    if (request->home != NULL && request->home[0] != '\0')
        snprintf(home, sizeof home, "%s", request->home);
    else
        snprintf(home, sizeof home, "/home/%s", request->name);

    if (shell == NULL || shell[0] == '\0')
        shell = "/bin/zsh";

    sqlite3_stmt* insert = NULL;

    int status = 0;

    sqlite3_exec(database, "BEGIN IMMEDIATE", NULL, NULL, NULL);

    if (statement(database, &insert,
                  "INSERT INTO users(name, uid, gid, gecos, home, shell)"
                  "VALUES(?1,?2,?3,?4,?5,?6)") != 0) {
        status = -1;
    }
    else {
        bind_text(insert, 1, request->name);
        sqlite3_bind_int64(insert, 2, assigned_uid);
        sqlite3_bind_int64(insert, 3, assigned_gid);
        bind_text(insert, 4, request->gecos != NULL ? request->gecos : "");
        bind_text(insert, 5, home);
        bind_text(insert, 6, shell);

        if (sqlite3_step(insert) != SQLITE_DONE)
            status = -1;

        sqlite3_finalize(insert);
    }

    for (unsigned index = 0; status == 0 && index < request->group_count; ++index) {
        sqlite3_stmt* join = NULL;

        if (statement(database, &join,
                      "INSERT OR IGNORE INTO members(group_name, user_name)"
                      "SELECT name, ?2 FROM groups WHERE name = ?1") != 0) {
            status = -1;

            break;
        }

        bind_text(join, 1, request->groups[index]);
        bind_text(join, 2, request->name);

        if (sqlite3_step(join) != SQLITE_DONE)
            status = -1;

        sqlite3_finalize(join);
    }

    sqlite3_exec(database, status == 0 ? "COMMIT" : "ROLLBACK", NULL, NULL, NULL);

    sqlite3_close(database);

    if (status != 0)
        return fail(error, error_size, "%s: cannot create the account", request->name);

    if (authd_account_sync(config, error, error_size) != 0)
        return -1;

    if (uid != NULL)
        *uid = assigned_uid;

    if (gid != NULL)
        *gid = assigned_gid;

    return 0;
}

int authd_account_modify(const struct authd_config*          config,
                         const struct authd_account_request* request, char* error,
                         size_t error_size) {
    if (request == NULL || !name_ok(request->name))
        return fail(error, error_size, "bad account name");

    sqlite3* database = NULL;

    if (open_store(config, &database, error, error_size) != 0)
        return -1;

    if (exists(database, "SELECT 1 FROM users WHERE name = ?1", request->name) != 1) {
        sqlite3_close(database);

        return fail(error, error_size, "%s: no such account", request->name);
    }

    if (request->new_name != NULL && request->new_name[0] != '\0' &&
        strcmp(request->new_name, request->name) != 0) {
        if (!name_ok(request->new_name) ||
            exists(database, "SELECT 1 FROM users WHERE name = ?1", request->new_name) !=
                0) {
            sqlite3_close(database);

            return fail(error, error_size, "%s: the new name is taken",
                        request->new_name);
        }
    }

    sqlite3_stmt* update = NULL;

    int status = 0;

    sqlite3_exec(database, "BEGIN IMMEDIATE", NULL, NULL, NULL);

    if (statement(database, &update,
                  "UPDATE users SET"
                  "  uid = CASE WHEN ?2 != 0 THEN ?2 ELSE uid END,"
                  "  gid = CASE WHEN ?3 != 0 THEN ?3 ELSE gid END,"
                  "  home = CASE WHEN ?4 != '' THEN ?4 ELSE home END,"
                  "  shell = CASE WHEN ?5 != '' THEN ?5 ELSE shell END,"
                  "  gecos = CASE WHEN ?6 != '' THEN ?6 ELSE gecos END,"
                  "  name = CASE WHEN ?7 != '' THEN ?7 ELSE name END"
                  " WHERE name = ?1") != 0) {
        status = -1;
    }
    else {
        bind_text(update, 1, request->name);
        sqlite3_bind_int64(update, 2, request->uid);
        sqlite3_bind_int64(update, 3, request->gid);
        bind_text(update, 4, request->home != NULL ? request->home : "");
        bind_text(update, 5, request->shell != NULL ? request->shell : "");
        bind_text(update, 6, request->gecos != NULL ? request->gecos : "");
        bind_text(update, 7, request->new_name != NULL ? request->new_name : "");

        if (sqlite3_step(update) != SQLITE_DONE)
            status = -1;

        sqlite3_finalize(update);
    }

    const char* target = request->new_name != NULL && request->new_name[0] != '\0'
                             ? request->new_name
                             : request->name;

    if (status == 0 && request->have_groups) {
        sqlite3_stmt* clear = NULL;

        if (statement(database, &clear, "DELETE FROM members WHERE user_name = ?1") ==
            0) {
            bind_text(clear, 1, request->name);
            (void) sqlite3_step(clear);
            sqlite3_finalize(clear);
        }

        for (unsigned index = 0; status == 0 && index < request->group_count; ++index) {
            sqlite3_stmt* join = NULL;

            if (statement(database, &join,
                          "INSERT OR IGNORE INTO members(group_name, user_name)"
                          "SELECT name, ?2 FROM groups WHERE name = ?1") != 0) {
                status = -1;

                break;
            }

            bind_text(join, 1, request->groups[index]);
            bind_text(join, 2, target);

            if (sqlite3_step(join) != SQLITE_DONE)
                status = -1;

            sqlite3_finalize(join);
        }
    }
    else if (status == 0 && strcmp(target, request->name) != 0) {
        sqlite3_stmt* rename_members = NULL;

        if (statement(database, &rename_members,
                      "UPDATE members SET user_name = ?2 WHERE user_name = ?1") == 0) {
            bind_text(rename_members, 1, request->name);
            bind_text(rename_members, 2, target);
            (void) sqlite3_step(rename_members);
            sqlite3_finalize(rename_members);
        }
    }

    sqlite3_exec(database, status == 0 ? "COMMIT" : "ROLLBACK", NULL, NULL, NULL);

    sqlite3_close(database);

    if (status != 0)
        return fail(error, error_size, "%s: cannot update the account", request->name);

    return authd_account_sync(config, error, error_size);
}

static int remove_tree(const char* path) {
    struct stat info;

    if (lstat(path, &info) != 0)
        return errno == ENOENT ? 0 : -1;

    if (!S_ISDIR(info.st_mode))
        return remove(path);

    DIR* directory = opendir(path);
    if (directory == NULL)
        return -1;

    int status = 0;

    struct dirent* entry = NULL;

    while (status == 0 && (entry = readdir(directory)) != NULL) {
        if (strcmp(entry->d_name, ".") == 0 || strcmp(entry->d_name, "..") == 0)
            continue;

        char child[authd_path_max];

        if (snprintf(child, sizeof child, "%s/%s", path, entry->d_name) >=
            (int) sizeof child) {
            status = -1;

            break;
        }

        status = remove_tree(child);
    }

    closedir(directory);

    return status == 0 ? rmdir(path) : status;
}

int authd_account_delete(const struct authd_config*          config,
                         const struct authd_account_request* request, char* error,
                         size_t error_size) {
    if (request == NULL || !name_ok(request->name))
        return fail(error, error_size, "bad account name");

    sqlite3* database = NULL;

    if (open_store(config, &database, error, error_size) != 0)
        return -1;

    sqlite3_stmt* query = NULL;

    char home[authd_path_max] = {0};

    if (statement(database, &query, "SELECT home FROM users WHERE name = ?1") == 0) {
        bind_text(query, 1, request->name);

        if (sqlite3_step(query) == SQLITE_ROW)
            snprintf(home, sizeof home, "%s",
                     (const char*) sqlite3_column_text(query, 0));

        sqlite3_finalize(query);
    }

    if (home[0] == '\0') {
        sqlite3_close(database);

        return fail(error, error_size, "%s: no such account", request->name);
    }

    int status = 0;

    sqlite3_exec(database, "BEGIN IMMEDIATE", NULL, NULL, NULL);

    sqlite3_stmt* drop = NULL;

    if (statement(database, &drop, "DELETE FROM users WHERE name = ?1") == 0) {
        bind_text(drop, 1, request->name);

        if (sqlite3_step(drop) != SQLITE_DONE)
            status = -1;

        sqlite3_finalize(drop);
    }
    else {
        status = -1;
    }

    if (status == 0 &&
        statement(database, &drop, "DELETE FROM members WHERE user_name = ?1") == 0) {
        bind_text(drop, 1, request->name);

        if (sqlite3_step(drop) != SQLITE_DONE)
            status = -1;

        sqlite3_finalize(drop);
    }
    else if (status == 0) {
        status = -1;
    }

    sqlite3_exec(database, status == 0 ? "COMMIT" : "ROLLBACK", NULL, NULL, NULL);

    sqlite3_close(database);

    if (status != 0)
        return fail(error, error_size, "%s: cannot delete the account", request->name);

    if (authd_account_sync(config, error, error_size) != 0)
        return -1;

    if (request->remove_home && remove_tree(home) != 0)
        return fail(error, error_size, "%s: cannot remove the home directory", home);

    return 0;
}
