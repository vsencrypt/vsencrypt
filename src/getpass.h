#if defined(_MSC_VER) || defined(_WIN32) || defined(_WIN64)
const char *getpass(const char *prompt);
#else
#include <pwd.h>    // getpass()
#include <unistd.h> // getpass()
#endif
