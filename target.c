/* Deliberately vulnerable packet parser. For fuzzing practice only.
 * Format: "PKT" | type (1 byte) | length (1 byte) | payload */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void handle_name(const unsigned char *p, size_t len) {
    char name[16];
    memcpy(name, p, len);               /* BUG: no check against sizeof(name) */
    name[len < 15 ? len : 15] = '\0';
    printf("name: %s\n", name);
}

static void handle_sum(const unsigned char *p, size_t declared) {
    unsigned sum = 0;
    for (size_t i = 0; i < declared; i++) sum += p[i];  /* BUG: trusts declared length */
    printf("sum: %u\n", sum);
}

static void handle_average(const unsigned char *p, size_t len) {
    if (len == 0 && p == NULL) return;
    int total = 0;
    for (size_t i = 0; i < len; i++) total += p[i];
    printf("avg: %d\n", total / (int)len);              /* BUG: len can be 0 */
}

int main(void) {
    unsigned char in[512];
    size_t n = fread(in, 1, sizeof(in), stdin);
    if (n < 5 || memcmp(in, "PKT", 3) != 0) return 0;

    size_t declared = in[4], actual = n - 5;
    unsigned char *payload = malloc(actual ? actual : 1);
    if (!payload) return 1;
    memcpy(payload, in + 5, actual);
    size_t safe = declared < actual ? declared : actual;

    switch (in[3]) {
        case 1: handle_name(payload, safe); break;
        case 2: handle_sum(payload, declared); break;
        case 3: handle_average(payload, safe); break;
    }
    free(payload);
    return 0;
}
