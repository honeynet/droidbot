# ADB Troubleshooting

Before starting DroidBot, confirm that an Android device or emulator is visible:

```shell
adb devices
```

If the list is empty:

- Start an emulator from Android Studio or start the emulator binary directly.
- Enable USB debugging on a physical device.
- Verify that `platform-tools` is included in your `PATH`.
- Restart the ADB server with `adb kill-server` followed by `adb start-server`.

A recognized device should appear as a serial followed by `device`.
