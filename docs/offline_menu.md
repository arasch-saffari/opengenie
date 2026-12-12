# Offline menu and About screen

The offline model starts in **Recording mode** and navigates the stock v2.8.4 **Recording mode** and **Genie settings** lists. The tests supply events and the Sync status directly. Addresses use the [verified Ghidra 12.2 reference listing](analysis_status.md#reference-run-at-0x08008000-2026-12-11) at static base `0x08008000`.

## Row selection and screen routes

The list constructor zeros the selection index at `0x08026426`. The table at `0x080265b4` sends event 2 to `0x08026750` and event 3 to `0x080266bc`. The former remembers the last eligible widget before the current index, and the latter finds the first eligible widget after it. The paths at `0x080267e2` and `0x0802673a–0x0802674e` leave the index in place when no candidate exists. Both use the widget checks at `0x08026ca8` and `0x08026bd0`. Events 2 and 3 therefore move the logical selection without wrapping. The host model stores only the selectable rows and omits the viewport and drawing calls.

| From | Selected row | Destination and evidence |
| --- | --- | --- |
| Recording mode (0) | Timelapse | ID 21 at `0x08017f6a`, routed through `0x0802a1d6` to the Timelapse constructor `0x0801d4dc`. |
| Recording mode (0) | Video | ID 22 at `0x08017f94`, routed through `0x0802a1b2` to `0x0801ed60`. |
| Recording mode (0) | Auto start | ID 5 at `0x08017fe2`, routed through `0x0802a436` to `0x0801dd48`. One title in that constructor is Timelapse settings. |
| Recording mode (0) | Settings | ID 2 at `0x08018036`, routed through `0x0802a47c` to `0x0801bf30`. |
| Genie settings (2) | Help | ID 6 at `0x0801bf88`, routed through `0x0802a414` to the Need a hand? screen at `0x08018250`. |
| Genie settings (2) | About | ID 1 at `0x0801bfa2–0x0801bfa4`, routed through `0x0802a49e` to `0x08014eb0`. |
| Genie settings (2) | Load factory defaults | ID 23 at `0x0801c580`, routed through `0x0802a190` to the Factory reset warning at `0x0801ac18`. The model handles opening and canceling this screen. |

Recording mode appends blank widgets through `0x08017fcc`, `0x0801800a`, and `0x08018020`. Their constructor leaves them disabled for selection (`0x08026b0c`). The settings order follows widget appends at `0x0801c58c–0x0801c5b4`, `0x0801c5f4`, and `0x0801c634–0x0801c65c`. The pointer at `0x0801c598` resolves to the Camera model widget stored at `0x0801c00e`. Camera interface and Language are constructed earlier, but the inspected append sequence does not add either to this screen's list.

Event 4 uses the explicit parent ID 0 set by Settings at `0x0801c678–0x0801c67a` or the previously visited screen ID from the stock history path. In the modeled routes, returning reconstructs the parent list and selects its first row. The model exposes the destination screens as navigation endpoints. Editing configuration values, confirming factory reset, and starting or testing a recording are outside this model.

## About screen and Sync values

| Behavior | Static evidence |
| --- | --- |
| Settings and About are distinct screen IDs | The halfword table at `0x0802a062` maps screen ID 2 to `0x0802a47c`, which loads the settings constructor pointer from `0x0802a524` and calls it at `0x0802a0bc`. Screen ID 1 maps to `0x0802a49e`, which loads the About constructor pointer from `0x0802a52c` and reaches the same indirect call. |
| Event 5 activates the selected About row | `0x08021e4e–0x08021e52` passes event 5 to the dispatcher. Settings creates the About row at `0x0801bf98–0x0801bfa4` with destination ID 1 at row offset `+4` and adds it to the widget list at `0x0801c590–0x0801c594`. The selection handler referenced at `0x0803302c` dispatches event 5 to the selected widget through its vtable at `0x08026698–0x080266aa`. With the About row defaults from `0x08026b20`, its activation handler `0x08026a44` uses that destination ID at `0x08026a60–0x08026a70`. |
| Event 4 returns from About to the previous settings screen | `0x08014d92–0x08014d96` passes event 4. The dispatcher takes a separate path at `0x0802a54e–0x0802a550`. About keeps the default return ID `-1` from `0x08029ace`, so dispatch pops a screen ID from the history and invokes it at `0x0802a678–0x0802a6b0`. The offline scenario supplies Settings as the parent. |
| The two Mini labels depend on the status byte | Within the dispatcher, `0x0802a542–0x0802a548` drops events when the byte at `0x2000a412` is exactly 1. In the About constructor, `0x08014f8a–0x08014fa6` adds both Mini labels for a nonzero byte. The host fixtures exercise 0, 1, and 4. A stock writer stores 4 at `0x0801f730`. |
| About takes a snapshot of the two Sync values during construction | `0x08014f2e–0x08014f4c` reads the battery byte, multiplies by ten, and formats it with minimum width three followed by a percent sign. `0x08014f52–0x08014f64` supplies the firmware-text buffer. At `0x08026c36–0x08026c40` each widget keeps its own duplicated text via `0x080222fc`. This model updates its view on entry. See the [Sync stores](protocol_catalog.md#original-genie-wired-sync). |

The firmware-text projection stops at the first NUL byte or the end of the ten-byte Sync field. It supplies its own terminator even for a frame with no NUL. That bound is a deliberate OpenGenie choice. The original constructor uses a C-string copy, while the verified stock Sync store writes ten bytes.

Physical button identity, debounce timing, screen redraw scheduling, and LCD behavior remain outside this check. See the [hardware gaps](open_gaps.md).

## Reproduce the checks

The existing export was checked against GNU Arm objdump 2.47.20260726. The navigation comparison matched 2,732 instruction starts across thirteen selected functions. The earlier About comparison matched 2,317 instruction starts across twelve selected functions. The export has no function record for the handler at `0x08026a44`, so its 25 listed instructions were checked separately with a bounded raw-image disassembly.

```sh
export_dir=analysis/generated/reference-2026-12-11
python3 scripts/crosscheck_thumb_objdump.py Genie_v2.8.4.bin "$export_dir" \
  --base 0x08008000 \
  --entries 0x08017f38,0x08018250,0x0801ac18,0x0801bf30,0x0801d4dc,0x0801dd48,0x0801ed60,0x0802641c,0x080264dc,0x080265a4,0x08026ac0,0x0802a034,0x0802a53c \
  --summary-only --output analysis/generated/offline-menu-navigation-crosscheck.json
python3 scripts/crosscheck_thumb_objdump.py Genie_v2.8.4.bin "$export_dir" \
  --base 0x08008000 \
  --entries 0x08014998,0x08014eb0,0x0801bf30,0x08021e04,0x0802641c,0x080265a4,0x08026b20,0x08026bf0,0x08029ab0,0x08029c44,0x0802a034,0x0802a53c \
  --summary-only --output analysis/generated/sol-05-thumb-crosscheck.json
arm-none-eabi-objdump -D -b binary -m arm -M force-thumb --adjust-vma=0x08008000 \
  --start-address=0x08026a44 --stop-address=0x08026a7e Genie_v2.8.4.bin
python3 -m unittest discover -s firmware/offline -v
```
