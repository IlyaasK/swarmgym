#include "sqliteInt.h"
#ifndef SQLITE_OMIT_COMPILEOPTION_DIAGS
int sqlite3_compileoption_used(const char *z){ (void)z; return 0; }
const char *sqlite3_compileoption_get(int N){ (void)N; return 0; }
#endif
