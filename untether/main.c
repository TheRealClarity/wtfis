#include "jailbreak.h"
#include "trigon-legacy.h"

int main(void) {
#ifndef UNTETHER
    openlog("wtfis", LOG_PID | LOG_CONS, LOG_USER);
#endif
    LOG("Give me tfp0");
    ret_t ret = trigon_legacy();
    if (ret != RET_SUCCESS) {
        ERR("Failed to get tfp0!");
        return -69;
    }
    int lol = jailbreak();
    if (lol == 0) {
        LOG("Jailbreak successful");
        return 0;
    }
    ERR("Failed to patch Kernel!");
    return -1;
}
