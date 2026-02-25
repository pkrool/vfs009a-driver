// SPDX-License-Identifier: GPL-2.0-or-later
/*
 * vfs009a_main.c — Module entry point for the Synaptics 06cb:009a
 *                  fingerprint sensor Linux kernel driver.
 *
 * Registers a USB driver via usb_register().  On probe:
 *   1. Claim the USB interface
 *   2. Set up endpoints and I/O buffers  (vfs009a_usb_setup)
 *   3. Run the pre-TLS static init sequence  (vfs009a_do_init)
 *   4. Open the TLS session  (vfs009a_tls_open)
 *   5. Read ROM info + sensor type  (vfs009a_get_rom_info / identify_sensor)
 *   6. Register a misc char device at /dev/vfs009a
 *   7. Expose sysfs attribute `sensor_info`
 *
 * Module parameter:
 *   debug=1   — enable verbose dev_dbg output (requires dynamic debug or
 *               pr_debug compiled in with CONFIG_DYNAMIC_DEBUG)
 */

#include <linux/module.h>
#include <linux/kernel.h>
#include <linux/usb.h>
#include <linux/slab.h>
#include <linux/mutex.h>
#include <linux/fs.h>
#include <linux/uaccess.h>
#include <linux/miscdevice.h>

#include "vfs009a.h"

MODULE_LICENSE("GPL v2");
MODULE_AUTHOR("pkrool");
MODULE_DESCRIPTION("Linux kernel driver for Synaptics 06cb:009a fingerprint sensor");
MODULE_VERSION("0.1.0");

/* -----------------------------------------------------------------------
 * Module parameters
 * --------------------------------------------------------------------- */
static bool debug;
module_param(debug, bool, 0644);
MODULE_PARM_DESC(debug, "Enable verbose debug output (default: off)");

/* -----------------------------------------------------------------------
 * USB device ID table
 * --------------------------------------------------------------------- */
static const struct usb_device_id vfs009a_id_table[] = {
	{ USB_DEVICE(VFS009A_VENDOR_ID, VFS009A_PRODUCT_ID) },
	{ }  /* terminator */
};
MODULE_DEVICE_TABLE(usb, vfs009a_id_table);

/* -----------------------------------------------------------------------
 * Sysfs attribute: /sys/bus/usb/drivers/vfs009a/.../sensor_info
 * --------------------------------------------------------------------- */
static ssize_t sensor_info_show(struct device *d,
				struct device_attribute *attr, char *buf)
{
	struct usb_interface *intf = to_usb_interface(d);
	struct vfs009a_dev *dev   = usb_get_intfdata(intf);

	if (!dev)
		return -ENODEV;

	if (!dev->initialized)
		return scnprintf(buf, PAGE_SIZE, "not initialized\n");

	return scnprintf(buf, PAGE_SIZE,
		"vendor:  %04x\n"
		"product: %04x\n"
		"fw:      v%u.%u (build %u, ts %u)\n"
		"product_id: 0x%02x\n"
		"sensor:  %s\n"
		"tls:     %s\n",
		VFS009A_VENDOR_ID,
		VFS009A_PRODUCT_ID,
		dev->fw_major, dev->fw_minor,
		dev->fw_build, dev->fw_timestamp,
		dev->fw_product,
		dev->sensor_name[0] ? dev->sensor_name : "(not identified)",
		dev->tls_ready ? "open" : "closed");
}
static DEVICE_ATTR_RO(sensor_info);

static struct attribute *vfs009a_attrs[] = {
	&dev_attr_sensor_info.attr,
	NULL,
};
static const struct attribute_group vfs009a_attr_group = {
	.attrs = vfs009a_attrs,
};

/* -----------------------------------------------------------------------
 * char device file operations  (/dev/vfs009a)
 *
 * Phase 1: open/release + a simple read that returns sensor_info text.
 * Phase 2: add ioctl for enroll / verify / led control.
 * --------------------------------------------------------------------- */
static int vfs009a_fops_open(struct inode *inode, struct file *file)
{
	struct vfs009a_dev *dev =
		container_of(file->private_data, struct vfs009a_dev, misc);

	if (!dev->initialized)
		return -EAGAIN;

	file->private_data = dev;
	vfs009a_dbg(dev, "char device opened\n");
	return nonseekable_open(inode, file);
}

static int vfs009a_fops_release(struct inode *inode, struct file *file)
{
	return 0;
}

static ssize_t vfs009a_fops_read(struct file *file, char __user *ubuf,
				  size_t count, loff_t *ppos)
{
	struct vfs009a_dev *dev = file->private_data;
	char info[256];
	ssize_t len;

	if (!dev)
		return -ENODEV;

	len = scnprintf(info, sizeof(info),
			"vendor=0x%04x product=0x%04x fw=v%u.%u tls=%s\n",
			VFS009A_VENDOR_ID, VFS009A_PRODUCT_ID,
			dev->fw_major, dev->fw_minor,
			dev->tls_ready ? "open" : "closed");

	return simple_read_from_buffer(ubuf, count, ppos, info, len);
}

static const struct file_operations vfs009a_fops = {
	.owner   = THIS_MODULE,
	.open    = vfs009a_fops_open,
	.release = vfs009a_fops_release,
	.read    = vfs009a_fops_read,
	.llseek  = noop_llseek,
};

/* -----------------------------------------------------------------------
 * USB probe — called when device is plugged in / driver loaded
 * --------------------------------------------------------------------- */
static int vfs009a_probe(struct usb_interface *intf,
			 const struct usb_device_id *id)
{
	struct vfs009a_dev *dev;
	int ret;

	dev_info(&intf->dev,
		 "vfs009a: probe called for USB device %04x:%04x\n",
		 id->idVendor, id->idProduct);

	/* Allocate per-device context */
	dev = kzalloc(sizeof(*dev), GFP_KERNEL);
	if (!dev)
		return -ENOMEM;

	dev->udev = usb_get_dev(interface_to_usbdev(intf));
	dev->intf = intf;
	mutex_init(&dev->lock);

	usb_set_intfdata(intf, dev);

	/* Step 1: set configuration and map endpoints */
	ret = usb_set_interface(dev->udev, 0, 0);
	if (ret) {
		dev_warn(&intf->dev, "usb_set_interface failed: %d\n", ret);
		/* non-fatal — continue */
	}

	ret = vfs009a_usb_setup(dev);
	if (ret) {
		dev_err(&intf->dev, "USB setup failed: %d\n", ret);
		goto err_put_dev;
	}

	/* Step 2: run the pre-TLS static init sequence */
	mutex_lock(&dev->lock);
	ret = vfs009a_do_init(dev);
	mutex_unlock(&dev->lock);
	if (ret) {
		dev_err(&intf->dev, "device init failed: %d\n", ret);
		/* non-fatal in Phase 1 — sensor will be accessible via sysfs */
	}

	/* Step 3: open TLS session (Phase 1: partial — PRF self-test only) */
	mutex_lock(&dev->lock);
	ret = vfs009a_tls_open(dev);
	mutex_unlock(&dev->lock);
	if (ret)
		dev_warn(&intf->dev, "TLS open warning: %d\n", ret);

	dev->tls_ready = (dev->tls.state == VFS009A_TLS_OPEN);

	/* Step 4: read ROM info */
	if (dev->initialized) {
		mutex_lock(&dev->lock);
		vfs009a_get_rom_info(dev);
		vfs009a_identify_sensor(dev);
		mutex_unlock(&dev->lock);
	}

	/* Step 5: register sysfs attributes */
	ret = sysfs_create_group(&intf->dev.kobj, &vfs009a_attr_group);
	if (ret)
		dev_warn(&intf->dev, "sysfs group creation failed: %d\n", ret);

	/* Step 6: register misc char device */
	dev->misc.minor  = MISC_DYNAMIC_MINOR;
	dev->misc.name   = "vfs009a";
	dev->misc.fops   = &vfs009a_fops;
	dev->misc.parent = &intf->dev;

	ret = misc_register(&dev->misc);
	if (ret) {
		dev_warn(&intf->dev,
			 "misc_register failed: %d (continuing without /dev/vfs009a)\n",
			 ret);
	} else {
		dev->misc_registered = true;
		dev_info(&intf->dev, "registered /dev/vfs009a (minor %d)\n",
			 dev->misc.minor);
	}

	dev_info(&intf->dev, "vfs009a: probe complete%s\n",
		 dev->initialized ? " — init OK" : " — init FAILED (check dmesg)");
	return 0;

err_put_dev:
	usb_set_intfdata(intf, NULL);
	usb_put_dev(dev->udev);
	kfree(dev);
	return ret;
}

/* -----------------------------------------------------------------------
 * USB disconnect
 * --------------------------------------------------------------------- */
static void vfs009a_disconnect(struct usb_interface *intf)
{
	struct vfs009a_dev *dev = usb_get_intfdata(intf);

	dev_info(&intf->dev, "vfs009a: device disconnected\n");

	if (!dev)
		return;

	/* Unregister char device first to block new opens */
	if (dev->misc_registered)
		misc_deregister(&dev->misc);

	sysfs_remove_group(&intf->dev.kobj, &vfs009a_attr_group);

	mutex_lock(&dev->lock);
	vfs009a_tls_close(dev);
	vfs009a_usb_teardown(dev);
	mutex_unlock(&dev->lock);

	usb_set_intfdata(intf, NULL);
	usb_put_dev(dev->udev);
	kfree(dev);
}

/* -----------------------------------------------------------------------
 * USB driver struct
 * --------------------------------------------------------------------- */
static struct usb_driver vfs009a_driver = {
	.name       = "vfs009a",
	.probe      = vfs009a_probe,
	.disconnect = vfs009a_disconnect,
	.id_table   = vfs009a_id_table,
};

/* -----------------------------------------------------------------------
 * Module init / exit
 * --------------------------------------------------------------------- */
static int __init vfs009a_init(void)
{
	int ret;

	pr_info("vfs009a: loading driver for Synaptics %04x:%04x\n",
		VFS009A_VENDOR_ID, VFS009A_PRODUCT_ID);

	ret = usb_register(&vfs009a_driver);
	if (ret)
		pr_err("vfs009a: usb_register failed: %d\n", ret);

	return ret;
}

static void __exit vfs009a_exit(void)
{
	usb_deregister(&vfs009a_driver);
	pr_info("vfs009a: driver unloaded\n");
}

module_init(vfs009a_init);
module_exit(vfs009a_exit);
