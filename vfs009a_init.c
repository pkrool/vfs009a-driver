// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * vfs009a_init.c — Static initialization sequence for the 06cb:009a sensor.
 *
 * Implements the pre-TLS init sequence from python-validity usb.py send_init():
 *    1. CMD 0x01       — RomInfo.get()
 *    2. CMD 0x19
 *    3. CMD 0x4302     — get_fw_info() — parse err
 *    4. fw_blob_normal — always sent (581 bytes)
 *    5. fw_blob_clean_slate — additionally sent if err != 0 from step 3
 *
 * NOTE: MSG5 (0x3e) and MSG6 (0x40...) from spec.md are NOT part of the
 * pre-TLS raw init — they are post-TLS commands, sent after the TLS session
 * is established in Phase 2.
 *
 * Firmware blobs are extracted directly from
 * python-validity/validitysensor/blobs_9a.py and compiled into vfs009a_blobs.h
 * by regenerate_blobs.py — DO NOT type them by hand.
 */

#include <linux/kernel.h>
#include <linux/string.h>
#include <linux/slab.h>

#include "vfs009a.h"
#include "vfs009a_blobs.h"  /* fw_blob_normal, fw_blob_clean_slate, fw_blob_reset */

/* -----------------------------------------------------------------------
 * Static init messages
 * --------------------------------------------------------------------- */
static const u8 init_msg1[] = { 0x01 };
static const u8 init_msg2[] = { 0x19 };
static const u8 init_msg3[] = { 0x43, 0x02 };

/* -----------------------------------------------------------------------
 * Helper: send one raw USB command and check the first response byte.
 * Returns 0 on success (rsp[0] == 0x00), negative errno otherwise.
 * --------------------------------------------------------------------- */
static int send_and_check(struct vfs009a_dev *dev,
			  const u8 *msg, size_t msg_len,
			  const char *label)
{
	size_t rsp_len = 0;
	int ret;

	ret = vfs009a_usb_cmd(dev, msg, msg_len,
			      dev->rsp_buf, VFS009A_RSP_BUF_SIZE,
			      &rsp_len);
	if (ret) {
		vfs009a_err(dev, "init %s: USB error %d\n", label, ret);
		return ret;
	}

	if (rsp_len < 2) {
		vfs009a_err(dev, "init %s: response too short (%zu bytes)\n",
			    label, rsp_len);
		return -EIO;
	}

	if (dev->rsp_buf[0] != 0x00) {
		vfs009a_err(dev, "init %s: device error 0x%02x (full rsp: %02x %02x ...)\n",
			    label, dev->rsp_buf[0],
			    dev->rsp_buf[0], dev->rsp_buf[1]);
		return -EIO;
	}

	vfs009a_dbg(dev, "init %s: OK (%zu bytes)\n", label, rsp_len);
	return 0;
}

/* -----------------------------------------------------------------------
 * vfs009a_do_init() — run the pre-TLS initialization sequence.
 *
 * Mirrors python-validity usb.py send_init() exactly:
 *
 *   assert_status(cmd(0x01))
 *   assert_status(cmd(0x19))
 *   rsp = cmd(0x4302)              ← save for err check
 *   assert_status(cmd(fw_blob_normal))
 *   if rsp.err != 0:
 *       cmd(fw_blob_clean_slate)   ← additional, not checked
 * --------------------------------------------------------------------- */
int vfs009a_do_init(struct vfs009a_dev *dev)
{
	size_t rsp_len = 0;
	u16    fw_err  = 0;
	int    ret;

	vfs009a_info(dev, "starting pre-TLS init sequence\n");
	vfs009a_info(dev, "fw_blob_normal size: %zu bytes\n",
		     sizeof(fw_blob_normal));

	/* Step 1 */
	ret = send_and_check(dev, init_msg1, sizeof(init_msg1), "MSG1(0x01)");
	if (ret)
		return ret;

	/* Step 2 */
	ret = send_and_check(dev, init_msg2, sizeof(init_msg2), "MSG2(0x19)");
	if (ret)
		return ret;

	/* Step 3: get_fw_info — save response, don't assert on it yet */
	ret = vfs009a_usb_cmd(dev,
			      init_msg3, sizeof(init_msg3),
			      dev->rsp_buf, VFS009A_RSP_BUF_SIZE,
			      &rsp_len);
	if (ret) {
		vfs009a_err(dev, "init MSG3(0x4302): USB error %d\n", ret);
		return ret;
	}

	if (rsp_len >= 2) {
		fw_err = (u16)dev->rsp_buf[0] | ((u16)dev->rsp_buf[1] << 8);
		vfs009a_info(dev, "MSG3 fw_info err=0x%04x (%s)\n",
			     fw_err, fw_err ? "fwext not loaded" : "fwext loaded");
	}

	/* Step 4: always send the normal firmware blob */
	ret = send_and_check(dev,
			     fw_blob_normal, sizeof(fw_blob_normal),
			     "fw_blob_normal");
	if (ret)
		return ret;

	/* Step 5: additionally send clean-slate blob if fwext was absent */
	if (fw_err != 0) {
		vfs009a_info(dev, "sending fw_blob_clean_slate (%zu bytes)\n",
			     sizeof(fw_blob_clean_slate));
		/*
		 * python-validity does not assert the status of this call,
		 * so we don't either — just send and ignore the response.
		 */
		vfs009a_usb_cmd(dev,
				fw_blob_clean_slate, sizeof(fw_blob_clean_slate),
				dev->rsp_buf, VFS009A_RSP_BUF_SIZE, NULL);
	}

	dev->initialized = true;
	vfs009a_info(dev, "pre-TLS init sequence complete\n");
	return 0;
}
