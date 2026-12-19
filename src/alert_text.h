#ifndef KERNOX_ALERT_TEXT_H
#define KERNOX_ALERT_TEXT_H

enum { MAX_RULE_TEXT = 128 };

struct alert_text {
    char description[MAX_RULE_TEXT + 1];
    char potential[MAX_RULE_TEXT + 1];
};

#endif
