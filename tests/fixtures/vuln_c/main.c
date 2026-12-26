/* AEGIS test fixture — intentionally unsafe C (fake, not for production). */
#include <stdio.h>
#include <string.h>

int bad_index(void) {
    int arr[4];
    arr[7] = 1; /* cppcheck: arrayIndexOutOfBounds */
    return arr[0];
}

int main(int argc, char **argv) {
    char buf[64];
    if (argc > 1) {
        strcpy(buf, argv[1]);
        printf("%s\n", buf);
    }
    return bad_index();
}
