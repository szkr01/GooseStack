#ifdef _WIN32
#include <stdio.h>
#include <fcntl.h>
#include <io.h>
#endif

void stack_binary_stdio(void) {
#ifdef _WIN32
    _setmode(_fileno(stdin), _O_BINARY);
    _setmode(_fileno(stdout), _O_BINARY);
#endif
}
