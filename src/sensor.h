#ifndef KERNOX_SENSOR_H
#define KERNOX_SENSOR_H

#include "ktls.h"
#include "package.h"

struct sensor;
typedef int (*event_fn)(void *, void *, size_t);

const char *sensor_start(struct sensor **out, const struct package *package,
                         const struct detection *detection, event_fn emit, void *context);
void sensor_stop(struct sensor *sensor);
int sensor_drain(struct sensor *sensor);
int sensor_counters(struct sensor *sensor, uint64_t counts[2]);

#endif
