#pragma once
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if defined(_WIN32)
#include <windows.h>
#else
#include <termios.h>
#include <unistd.h>
#endif

static void read_pin(uint8_t *pin, size_t capacity) {
    fputs("Authenticator PIN (empty for enrolled built-in UV): ", stderr);
#if defined(_WIN32)
    HANDLE input = GetStdHandle(STD_INPUT_HANDLE);
    DWORD mode;
    if (!GetConsoleMode(input, &mode) ||
        !SetConsoleMode(input, mode & ~ENABLE_ECHO_INPUT))
        exit(1);
#else
    struct termios before, hidden;
    if (tcgetattr(STDIN_FILENO, &before))
        exit(1);
    hidden = before;
    hidden.c_lflag &= (tcflag_t)~ECHO;
    if (tcsetattr(STDIN_FILENO, TCSAFLUSH, &hidden))
        exit(1);
#endif
    char *result = fgets((char *)pin, (int)capacity, stdin);
#if defined(_WIN32)
    SetConsoleMode(input, mode);
#else
    tcsetattr(STDIN_FILENO, TCSAFLUSH, &before);
#endif
    fputc('\n', stderr);
    if (!result || !strchr((char *)pin, '\n'))
        exit(1);
    pin[strcspn((char *)pin, "\r\n")] = 0;
}
