# Starlink dish collector

Barnacle polls each configured dish over the local gRPC API
`SpaceX.API.Device.Device/Handle` on port 9200. The collector is
read-only: it sends `get_status`, `get_history`,
`dish_get_obstruction_map`, `get_device_info`, and `get_location`.
It never sends reboot, stow, unstow, power-save, or set-config.

## Config

Each dish is a named entry in the pretty-printed `starlink` array.
The full field list is in [config.md](config.md).

```json
{
  "name": "dish",
  "address": "192.168.100.1:9200",
  "sourceIp": "192.0.2.10",
  "display": "status",
  "downAfter": 3,
  "upAfter": 2,
  "timeout": "5s",
  "statusInterval": "15s",
  "historyInterval": "5m",
  "mapInterval": "1h"
}
```

`address` defaults to `192.168.100.1:9200`. Behind NAT, point each dish
at its forwarded `host:port`. `sourceIp` is optional. When set, the
outbound dialer binds that local address so policy routing can steer
the check. Poll intervals below 1s are rejected.

The `/config` editor lists dishes, keeps CSRF tokens on the forms, and
renames a dish in place with `orig_name`. Target and check edits use
the same `orig_name` field.

## Refreshing the protobufs

The vendored schema is
`internal/collect/starlink/proto/spacex/api/device/device.proto`.
Generated Go lives in `internal/collect/starlink/devicepb`. Builds do
not need `protoc` or a live dish.

To refresh field numbers from a dish that has reflection enabled:

```bash
grpcurl -plaintext 192.168.100.1:9200 list
grpcurl -plaintext 192.168.100.1:9200 describe SpaceX.API.Device.Request
grpcurl -plaintext -d '{"get_status":{}}' 192.168.100.1:9200 SpaceX.API.Device.Device/Handle
```

Then regenerate:

```bash
protoc -I internal/collect/starlink/proto \
  --go_out=. --go_opt=module=github.com/seanmcadam/barnacle \
  --go-grpc_out=. --go-grpc_opt=module=github.com/seanmcadam/barnacle \
  spacex/api/device/device.proto
```

Missing, zero, or deprecated fields are tolerated. The dish firmware
(`software_version`) is stored on the device-info blob with each status
poll. A `get_location` permission error is recorded as `disabled`.

## History stitching

`get_history` returns about 15 minutes of 1 Hz samples and a `current`
counter. Consecutive pulls keep only samples newer than the previous
counter, including ring wraparound. A counter that moves backwards is
treated as a dish reboot and the buffer is stored again.

## UI

The device detail page shows Starlink metrics, firmware and location,
dish-reported outages, and the obstruction map from
`/device/<name>/obstruction.png`. The dish name is the path key.
`address` and `sourceIp` are edited on `/config` under Starlink.

Dish outage `start_timestamp_ns` is nanoseconds since the GPS epoch
(`1980-01-06T00:00:00Z`). Barnacle converts that value to UTC, including
the 18 leap seconds GPS is ahead of UTC, before the outage is stored.
