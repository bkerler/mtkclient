default_ids = {
    0x0E8D: {0x0003: -1,  # MTK Brom
             0x6000: 2,  # MTK Preloader
             0x2000: -1,  # MTK Preloader
             0x2001: -1,  # MTK Preloader
             # 0x201D deliberately not listed: on some MTK devices it is the Android
             # MTP+ADB composite PID (booted phone), and matching it makes mtkclient
             # "connect" to it and abort instead of waiting for BROM.
             0x20FF: -1,  # MTK Preloader
             0x3000: -1},  # MTK Preloader
    0x1004: {0x6000: 2},  # LG Preloader
    0x22d9: {0x0006: -1},  # OPPO Preloader
    0x0FCE: {0xF200, -1,  # Sony Brom
             0xD1E9, -1,  # Sony Brom XA1
             0xD1E2, -1,  # Sony Brom
             0xD1EC, -1,  # Sony Brom L1
             0xD1DD, -1},  # Sony F3111
    0x0403: {0x6001, -1},  # FTDI
    0x1a86: {0x55d3, -1,  # QinHeng Electronics USB Single Serial CH343G
             0x7523, -1,  # QinHeng Electronics USB Single Serial CH340C
             0x5523, -1,  # CH341
             0x5512, -1},  # QinHeng Electronics USB Single Serial CH341A
    0x4348: {0x5523, -1},  # WCH CH340
    0x10C4: {0xEA60, -1},  # CP2102
    0x11CA: {0x0211, -1}  # CP2102
}
