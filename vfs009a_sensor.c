// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * vfs009a_sensor.c — High-level sensor command wrappers.
 *
 * After the static init + TLS handshake, these functions talk to the
 * sensor's application layer (commands go via tls_cmd / tls_app).
 *
 * In Phase 1 (TLS not yet fully operational) we fall back to raw USB
 * commands, which is enough to read ROM info and identify the sensor.
 *
 * Reference: python-validity/validitysensor/sensor.py
 */

#include <linux/kernel.h>
#include <linux/string.h>
#include <linux/slab.h>

#include "vfs009a.h"

/* -----------------------------------------------------------------------
 * ROM info (cmd 0x01)
 *
 * Sends a single byte 0x01. Response (after the 2-byte status):
 *   u32 timestamp
 *   u32 build
 *   u8  major
 *   u8  minor
 *   u8  <pad>
 *   u8  product
 *   u8  <pad x3>
 *   u8  u1
 *
 * Stores parsed fields in dev->fw_*.
 * --------------------------------------------------------------------- */
int vfs009a_get_rom_info(struct vfs009a_dev *dev)
{
	static const u8 cmd[] = { VFS009A_CMD_ROM_INFO };
	size_t rsp_len = 0;
	int ret;
	u8 *r;

	ret = vfs009a_tls_cmd(dev, cmd, sizeof(cmd),
			      dev->rsp_buf, VFS009A_RSP_BUF_SIZE, &rsp_len);
	if (ret) {
		vfs009a_err(dev, "get_rom_info: cmd failed: %d\n", ret);
		return ret;
	}

	if (rsp_len < 2) {
		vfs009a_err(dev, "get_rom_info: response too short\n");
		return -EIO;
	}

	if (dev->rsp_buf[0] != 0x00) {
		vfs009a_err(dev, "get_rom_info: device error 0x%02x\n",
			    dev->rsp_buf[0]);
		return -EIO;
	}

	/* Payload starts at offset 2 */
	if (rsp_len < 2 + 16) {
		vfs009a_warn(dev, "get_rom_info: short payload (%zu)\n",
			     rsp_len);
		return 0;
	}

	r = dev->rsp_buf + 2;

	/* Little-endian 32-bit fields */
	dev->fw_timestamp = (u32)r[0] | ((u32)r[1] << 8) |
			    ((u32)r[2] << 16) | ((u32)r[3] << 24);
	dev->fw_build     = (u32)r[4] | ((u32)r[5] << 8) |
			    ((u32)r[6] << 16) | ((u32)r[7] << 24);
	dev->fw_major     = r[8];
	dev->fw_minor     = r[9];
	/* r[10] = pad */
	dev->fw_product   = r[11];

	vfs009a_info(dev,
		     "ROM info: timestamp=%u build=%u v%u.%u product=0x%02x\n",
		     dev->fw_timestamp, dev->fw_build,
		     dev->fw_major, dev->fw_minor, dev->fw_product);
	return 0;
}

/* -----------------------------------------------------------------------
 * Identify sensor type (cmd 0x75)
 *
 * Response (after status): 4 zero bytes, u16 minor, u16 major.
 * We store the combined type in dev->sensor_type.
 * --------------------------------------------------------------------- */
int vfs009a_identify_sensor(struct vfs009a_dev *dev)
{
	static const u8 cmd[] = { VFS009A_CMD_IDENTIFY_SENSOR };
	size_t rsp_len = 0;
	int ret;
	u8 *r;
	u16 major, minor;

	ret = vfs009a_tls_cmd(dev, cmd, sizeof(cmd),
			      dev->rsp_buf, VFS009A_RSP_BUF_SIZE, &rsp_len);
	if (ret) {
		vfs009a_err(dev, "identify_sensor: cmd failed: %d\n", ret);
		return ret;
	}

	if (rsp_len < 2) {
		vfs009a_err(dev, "identify_sensor: response too short\n");
		return -EIO;
	}

	if (dev->rsp_buf[0] != 0x00) {
		vfs009a_err(dev, "identify_sensor: device error 0x%02x\n",
			    dev->rsp_buf[0]);
		return -EIO;
	}

	if (rsp_len < 2 + 8) {
		vfs009a_warn(dev, "identify_sensor: short payload\n");
		return 0;
	}

	r = dev->rsp_buf + 2; /* skip 2-byte status */
	/* r[0..3] = zeroes (confirmed by spec) */
	minor = (u16)r[4] | ((u16)r[5] << 8);
	major = (u16)r[6] | ((u16)r[7] << 8);

	dev->sensor_type = ((u32)major << 16) | minor;

	snprintf(dev->sensor_name, sizeof(dev->sensor_name),
		 "Synaptics-06cb:009a (major=0x%04x minor=0x%04x)",
		 major, minor);

	vfs009a_info(dev, "Sensor identified: %s\n", dev->sensor_name);
	return 0;
}

/* -----------------------------------------------------------------------
 * LED control (cmd 0x39 ...)
 *
 * The LED glow patterns below come from python-validity/sensor.py
 * glow_start_scan() and glow_end_scan().
 * --------------------------------------------------------------------- */
static const u8 led_on_cmd[] = {
	0x39, 0x20, 0xbf, 0x02, 0x00, 0xff, 0xff, 0x00,
	0x00, 0x01, 0x99, 0x00, 0x20, 0x00, 0x00, 0x00,
	0x00, 0x99, 0x99, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xff,
	0xff, 0x00, 0x00, 0x00, 0x99, 0x00, 0x20, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00
};

static const u8 led_off_cmd[] = {
	0x39, 0xf4, 0x01, 0x00, 0x00, 0xf4, 0x01, 0x00,
	0x00, 0x01, 0xff, 0x00, 0x20, 0x00, 0x00, 0x00,
	0x00, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xf4,
	0x01, 0x00, 0x00, 0x00, 0xff, 0x00, 0x20, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
	0x00, 0x00
};

int vfs009a_set_led(struct vfs009a_dev *dev, bool on)
{
	size_t rsp_len = 0;
	int ret;

	/*
	 * LED commands are application-layer (TLS-encrypted) per spec.
	 * In Phase 1 (TLS not open) we silently skip them rather than error.
	 */
	if (dev->tls.state != VFS009A_TLS_OPEN) {
		vfs009a_dbg(dev, "set_led: TLS not open, skipping LED cmd\n");
		return 0;
	}

	ret = vfs009a_tls_app(dev,
			      on ? led_on_cmd  : led_off_cmd,
			      on ? sizeof(led_on_cmd) : sizeof(led_off_cmd),
			      dev->rsp_buf, VFS009A_RSP_BUF_SIZE, &rsp_len);
	if (ret)
		vfs009a_warn(dev, "set_led(%s) failed: %d\n",
			     on ? "on" : "off", ret);
	return ret;
}
