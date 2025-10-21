#include "policy_engine.h"

void policy_engine_update(struct persona_result *r)
{
    (void)r;
    /* TODO: read latency/jitter averages */
    /* if high latency && bulk -> throttle */
    /* if low latency && gaming -> boost */
}
