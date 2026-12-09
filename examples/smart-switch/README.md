# Example: a serverless smart switch

A switch (relay, LED) that you control from anywhere: over the Internet through the HyperDHT,
or over the home LAN when the Internet is down. There is no cloud service, account or port
forwarding. Only controllers whose public keys you have allowed can connect.

- `switch.c` / `switch.h`: the application, shared by both builds (about 130 lines).
- `linux_main.c`: a Linux command line for the switch and for a controller.
- `esp32/`: ESP-IDF project that drives a GPIO.

## How it works

- **Topic:** everyone in a home shares a *home secret*. The topic is `BLAKE2b-256(secret)`.
  Switches join it as servers (to be found) and controllers as clients (to look).
- **Allowlist:** each side has an allowlist of public keys. A switch only accepts controllers on
  its list, and a controller only accepts switches on its own (if it has one). The handshake proves
  the keys, so knowing the secret is not enough to control anything.
- **Line protocol** over the encrypted connection:

  | Controller sends | Switch does | Switch answers |
  | --- | --- | --- |
  | (on connect) | | `state=on` or `state=off` |
  | `on` / `off` / `toggle` | sets the output | new `state=...` |
  | `status` | | `state=...` |
  | anything else | | `error=unknown-command` |

## Linux

Build with the project: `cmake -B build && cmake --build build -j`, which gives
`build/smart_switch`.

```
smart_switch switch  <bootstrap|public> <home-secret> <name> [allowed-key ...]
smart_switch control <bootstrap|public> <home-secret> <name> <on|off|toggle|status> [allowed-key ...]
```

- `public` uses the public HyperDHT. For local tests, give a testnet address
  (`node tests/node/testnet.js` prints one).
- `<name>` picks a stable identity: the key seed is `BLAKE2b-256(name)`, so the same name gives the
  same key on every run. This is for testing only; a real device stores a random seed, as the
  ESP32 build does.
- The controller stays connected for `SECONDS_TO_WAIT` seconds (default 15), printing every
  reply. It exits with 1 if no switch answered.

A run on a local testnet (output exactly as printed, keys shortened by the program):

```console
$ ./build/smart_switch control 127.0.0.1:49737 x phone status | head -1     # learn the phone's key
KEY d078980c11fae94b5888f6fe06554b0b0ceba53db35e715d6b941a5c1116f493

$ ./build/smart_switch switch 127.0.0.1:49737 my-home-secret lamp d078980c...f493 &
KEY 240f26ba304bd6a98566320d13649ea9b8e02a4feb50162fbdbc2f0dbacd67d3

$ SECONDS_TO_WAIT=8 ./build/smart_switch control 127.0.0.1:49737 my-home-secret phone toggle
KEY d078980c11fae94b5888f6fe06554b0b0ceba53db35e715d6b941a5c1116f493
CONNECTED 240f26ba304bd6a9
REPLY 240f26ba304bd6a9 state=off
REPLY 240f26ba304bd6a9 state=on
DONE replies=2
#   the switch printed: CONNECTED d078980c11fae94b / OUTPUT on / COMMAND toggle from d078980c11fae94b -> state=on

$ SECONDS_TO_WAIT=8 ./build/smart_switch control 127.0.0.1:49737 my-home-secret stranger on
KEY 403e2d2475e1437c438ef0a604f10683b16191df8e73d35cbbd0b5d83c3b7232
DONE replies=0                    # not on the lamp's list: refused, exit code 1
```

## ESP32

```bash
cd examples/smart-switch/esp32
idf.py set-target esp32
idf.py menuconfig      # "Smart switch": home secret, allowed keys, GPIO
                       # "Example Connection Configuration": Wi-Fi SSID and password
idf.py build flash monitor
```

The project needs the libsodium component:

- By default, `CMakeLists.txt` uses `LIBSODIUM_COMPONENT_DIR`, a checkout of
  `espressif/idf-extra-components/libsodium`.
- Or remove it from `EXTRA_COMPONENT_DIRS` and run `idf.py add-dependency espressif/libsodium`
  (the registry route hasn't been tried in this project, because its host was blocked here).

| Setting | Default | |
| --- | --- | --- |
| `SWITCH_HOME` | `change-me` | the home secret |
| `SWITCH_ALLOWED` | empty | comma-separated hex keys of controllers; **empty lets anyone who knows the secret in** |
| `SWITCH_BOOTSTRAP` | empty | `ip:port`; empty means the public DHT |
| `SWITCH_GPIO` | 2 | output pin (on many dev boards, the LED) |

At first boot the switch generates a random seed and stores it in NVS, so its key stays the same
across reboots and reflashes (until flash is erased). It prints `KEY <hex>` on the serial monitor.

### Pairing

1. Run a controller once to learn its key (the `KEY` line); on Linux, `smart_switch control
   public <secret> <name> status`.
2. Put that key in the switch's `SWITCH_ALLOWED` and flash it.
3. Note the switch's `KEY` from the serial monitor and pass it to the controller as an allowed
   key. That's optional, but it stops anyone else from pretending to be your switch.

Changing `SWITCH_ALLOWED` needs a rebuild. A real product would store the list in NVS and add
keys through a pairing mode, for example a button that accepts the next controller.

### In QEMU

The same app builds with Ethernet for Espressif's QEMU:

```bash
idf.py -B build-qemu -D SDKCONFIG=build-qemu/sdkconfig \
       -D SDKCONFIG_DEFAULTS="sdkconfig.defaults;sdkconfig.qemu" build
```

## Tested

| Test | Result |
| --- | --- |
| Linux, local testnet | allowed controller toggles; a stranger is refused (above) |
| Emulated ESP32 behind a NAT, Linux controller behind another | remote `on`/`off` over the emulated Internet; the device log shows `OUTPUT on` / `OUTPUT off` |
| Home uplink cut | a controller on the home LAN still switched it, via LAN discovery |
| Unknown controller key | refused on the switch |
| Wi-Fi build | 931 KB image, 39% of the app partition free |

Not yet tested: real hardware and Wi-Fi. The Wi-Fi build compiles; it has not run on a board.
