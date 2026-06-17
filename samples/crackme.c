#include <stdio.h>
#include <string.h>

void gadget_trap(void) {
    printf("糟糕! 你被困在死循环里.\n");
    while (1) {
        /* Intentional trap path for the ReAct search experiment. */
    }
}

int check_password(char *input) {
    if (strlen(input) != 4) {
        puts("密码错误!");
        return 0;
    }

    if (input[0] == 'A') {
        if (input[1] == 'B') {
            gadget_trap();
        }
        if (input[1] == 'Z') {
            if ((input[2] ^ 0x12) == 'q') {
                if ((input[3] + 3) == 'H') {
                    puts("成功! 已找到 Flag.");
                    return 1;
                }
            }
        }
    }

    puts("密码错误!");
    return 0;
}

int main(void) {
    char password[10];
    printf("请输入密码: ");
    scanf("%s", password);
    check_password(password);
    return 0;
}
