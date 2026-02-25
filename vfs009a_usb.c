// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * vfs009a_usb.c — USB transport layer for the vfs009a fingerprint driver.
 *
 * Handles:
 *   - Endpoint enumeration during probe (called from vfs009a_main.c)
 *   - Synchronous bulk command/response via EP01 (out) / EP81 (in)
 *   - Large image bulk read via EP82
 *   - Interrupt-driven notifications via EP83
 *
 * Protocol reference: Validity90/spec.md, python-validity/validitysensor/usb.py
 */

#include <linux/kernel.h>
#include <linux/slab.h>
#include <linux/usb.h>

#include "vfs009a.h"

/* -----------------------------------------------------------------------
 * Synchronous bulk command  (mirrors python-validity usb.cmd())
 *
 * Sends `out_len` bytes from `out` on EP_CMD_OUT, then reads the response
 * (up to `in_max` bytes) from EP_CMD_IN into `in`.  Sets *in_len to the
 * actual bytes received.
 *
 * Returns 0 on success, negative errno on error.
 * --------------------------------------------------------------------- */
int vfs009a_usb_cmd(struct vfs009a_dev *dev,
		    const void *out, size_t out_len,
		    void *in, size_t in_max, size_t *in_len)
{
	int ret;
	int actual;

	if (!dev || !dev->udev)
		return -ENODEV;

	/* Send command */
	ret = usb_bulk_msg(dev->udev,
			   usb_sndbulkpipe(dev->udev, VFS009A_EP_CMD_OUT),
			   (void *)out, (int)out_len,
			   &actual, VFS009A_USB_TIMEOUT_MS);
	if (ret) {
		vfs009a_err(dev, "bulk write failed: %d (sent %d/%zu)\n",
			    ret, actual, out_len);
		return ret;
	}

	vfs009a_dbg(dev, "cmd> %zu bytes sent\n", out_len);

	/* Read response */
	ret = usb_bulk_msg(dev->udev,
			   usb_rcvbulkpipe(dev->udev, VFS009A_EP_CMD_IN),
			   in, (int)in_max,
			   &actual, VFS009A_USB_TIMEOUT_MS);
	if (ret) {
		vfs009a_err(dev, "bulk read failed: %d (got %d bytes)\n",
			    ret, actual);
		return ret;
	}

	if (in_len)
		*in_len = (size_t)actual;

	vfs009a_dbg(dev, "cmd< %d bytes received\n", actual);
	return 0;
}

/* -----------------------------------------------------------------------
 * Read large image data from EP82  (mirrors python-validity usb.read_82())
 *
 * Called after a capture command to drain the raw fingerprint image data.
 * Uses a generous timeout since image transfer can be slow.
 * --------------------------------------------------------------------- */
int vfs009a_read_image(struct vfs009a_dev *dev,
		       u8 *buf, size_t buf_max, size_t *recv_len)
{
	int ret;
	int actual;

	ret = usb_bulk_msg(dev->udev,
			   usb_rcvbulkpipe(dev->udev, VFS009A_EP_IMG_IN),
			   buf, (int)buf_max,
			   &actual, VFS009A_USB_TIMEOUT_MS);
	if (ret && ret != -ETIMEDOUT) {
		vfs009a_err(dev, "image read failed: %d\n", ret);
		return ret;
	}

	if (recv_len)
		*recv_len = (size_t)actual;

	vfs009a_dbg(dev, "image< %d bytes\n", actual);
	return 0;
}

/* -----------------------------------------------------------------------
 * Interrupt URB completion handler
 * --------------------------------------------------------------------- */
static void vfs009a_int_urb_complete(struct urb *urb)
{
	struct vfs009a_dev *dev = urb->context;

	dev->int_status = urb->status;

	switch (urb->status) {
	case 0:
		/* Success — data is in dev->int_data */
		memcpy(dev->int_buf, urb->transfer_buffer,
		       urb->actual_length);
		break;
	case -ECONNRESET:
	case -ENOENT:
	case -ESHUTDOWN:
		/* URB unlinked (device going away) */
		vfs009a_dbg(dev, "int URB unlinked: %d\n", urb->status);
		break;
	default:
		vfs009a_warn(dev, "int URB error: %d\n", urb->status);
		break;
	}

	complete(&dev->int_completion);
}

/* -----------------------------------------------------------------------
 * Wait for a single interrupt notification from EP83
 * (mirrors python-validity usb.wait_int())
 *
 * Fills buf (up to buf_len bytes) with the interrupt payload.
 * Blocks until the interrupt arrives or USB_TIMEOUT_MS elapses.
 * --------------------------------------------------------------------- */
int vfs009a_wait_interrupt(struct vfs009a_dev *dev,
			   u8 *buf, size_t buf_len, size_t *recv_len)
{
	int ret;
	unsigned long timeout_jiffies;

	if (!dev->int_urb)
		return -ENODEV;

	/* Re-initialise completion */
	reinit_completion(&dev->int_completion);

	/* Fill and resubmit the interrupt URB */
	usb_fill_int_urb(dev->int_urb, dev->udev,
			 usb_rcvintpipe(dev->udev, VFS009A_EP_INT_IN),
			 dev->int_data, VFS009A_INT_BUF_SIZE,
			 vfs009a_int_urb_complete, dev,
			 dev->ep_int_in ? dev->ep_int_in->bInterval : 1);

	ret = usb_submit_urb(dev->int_urb, GFP_KERNEL);
	if (ret) {
		vfs009a_err(dev, "failed to submit int URB: %d\n", ret);
		return ret;
	}

	/* Wait */
	timeout_jiffies = msecs_to_jiffies(VFS009A_USB_TIMEOUT_MS);
	if (!wait_for_completion_timeout(&dev->int_completion,
					 timeout_jiffies)) {
		usb_kill_urb(dev->int_urb);
		vfs009a_warn(dev, "interrupt timed out\n");
		return -ETIMEDOUT;
	}

	if (dev->int_status)
		return dev->int_status;

	if (buf && buf_len) {
		size_t copy = min(buf_len,
				  (size_t)dev->int_urb->actual_length);
		memcpy(buf, dev->int_buf, copy);
		if (recv_len)
			*recv_len = copy;
	}

	return 0;
}

/* -----------------------------------------------------------------------
 * Enumerate endpoints and allocate I/O resources.
 * Called from vfs009a_main.c probe after the interface is claimed.
 * --------------------------------------------------------------------- */
int vfs009a_usb_setup(struct vfs009a_dev *dev)
{
	struct usb_host_interface *iface_desc;
	struct usb_endpoint_descriptor *ep;
	int i, ret = 0;

	iface_desc = dev->intf->cur_altsetting;

	/* Walk endpoints and map the four we need */
	for (i = 0; i < iface_desc->desc.bNumEndpoints; i++) {
		ep = &iface_desc->endpoint[i].desc;

		if (usb_endpoint_is_bulk_out(ep) &&
		    ep->bEndpointAddress == VFS009A_EP_CMD_OUT) {
			dev->ep_cmd_out = ep;
			vfs009a_dbg(dev, "EP CMD_OUT: 0x%02x\n",
				    ep->bEndpointAddress);

		} else if (usb_endpoint_is_bulk_in(ep) &&
			   ep->bEndpointAddress == VFS009A_EP_CMD_IN) {
			dev->ep_cmd_in = ep;
			vfs009a_dbg(dev, "EP CMD_IN : 0x%02x\n",
				    ep->bEndpointAddress);

		} else if (usb_endpoint_is_bulk_in(ep) &&
			   ep->bEndpointAddress == VFS009A_EP_IMG_IN) {
			dev->ep_img_in = ep;
			vfs009a_dbg(dev, "EP IMG_IN : 0x%02x\n",
				    ep->bEndpointAddress);

		} else if (usb_endpoint_is_int_in(ep) &&
			   ep->bEndpointAddress == VFS009A_EP_INT_IN) {
			dev->ep_int_in = ep;
			vfs009a_dbg(dev, "EP INT_IN : 0x%02x\n",
				    ep->bEndpointAddress);
		}
	}

	/* Mandatory endpoints check */
	if (!dev->ep_cmd_out || !dev->ep_cmd_in) {
		dev_err(&dev->intf->dev,
			"vfs009a: missing mandatory bulk endpoints\n");
		return -ENODEV;
	}

	/* Allocate shared buffers */
	dev->cmd_buf = kzalloc(VFS009A_CMD_BUF_SIZE, GFP_KERNEL);
	dev->rsp_buf = kzalloc(VFS009A_RSP_BUF_SIZE, GFP_KERNEL);
	dev->img_buf = kzalloc(VFS009A_IMG_BUF_SIZE, GFP_KERNEL);
	dev->int_buf = kzalloc(VFS009A_INT_BUF_SIZE, GFP_KERNEL);

	if (!dev->cmd_buf || !dev->rsp_buf ||
	    !dev->img_buf || !dev->int_buf) {
		ret = -ENOMEM;
		goto err_free_bufs;
	}

	/* Allocate and init interrupt URB */
	dev->int_urb = usb_alloc_urb(0, GFP_KERNEL);
	if (!dev->int_urb) {
		ret = -ENOMEM;
		goto err_free_bufs;
	}

	init_completion(&dev->int_completion);

	vfs009a_info(dev, "USB endpoints mapped OK\n");
	return 0;

err_free_bufs:
	kfree(dev->cmd_buf);
	kfree(dev->rsp_buf);
	kfree(dev->img_buf);
	kfree(dev->int_buf);
	dev->cmd_buf = dev->rsp_buf = dev->img_buf = dev->int_buf = NULL;
	return ret;
}

/* -----------------------------------------------------------------------
 * Release all USB resources.
 * --------------------------------------------------------------------- */
void vfs009a_usb_teardown(struct vfs009a_dev *dev)
{
	if (dev->int_urb) {
		usb_kill_urb(dev->int_urb);
		usb_free_urb(dev->int_urb);
		dev->int_urb = NULL;
	}

	kfree(dev->cmd_buf);
	kfree(dev->rsp_buf);
	kfree(dev->img_buf);
	kfree(dev->int_buf);
	dev->cmd_buf = dev->rsp_buf = dev->img_buf = dev->int_buf = NULL;

	vfs009a_info(dev, "USB resources released\n");
}
