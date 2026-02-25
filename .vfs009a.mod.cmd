savedcmd_vfs009a.mod := printf '%s\n'   vfs009a_main.o vfs009a_usb.o vfs009a_init.o vfs009a_tls.o vfs009a_sensor.o | awk '!x[$$0]++ { print("./"$$0) }' > vfs009a.mod
