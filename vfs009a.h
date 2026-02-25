/* SPDX-License-Identifier: GPL-2.0-or-later */
/*
 * vfs009a.h — Shared definitions for the Synaptics 06cb:009a fingerprint sensor
 *             Linux kernel driver.
 *
 * Protocol reverse-engineered by:
 *   nmikhailov   — https://github.com/nmikhailov/Validity90
 *   uunicorn     — https://github.com/uunicorn/python-validity
 *
 * Driver author: pkrool
 */

#ifndef _VFS009A_H
#define _VFS009A_H

#include <linux/usb.h>
#include <linux/mutex.h>
#include <linux/completion.h>
#include <linux/miscdevice.h>

/* -----------------------------------------------------------------------
 * USB identity
 * --------------------------------------------------------------------- */
#define VFS009A_VENDOR_ID   0x06cb
#define VFS009A_PRODUCT_ID  0x009a

/* -----------------------------------------------------------------------
 * USB endpoints  (from python-validity/validitysensor/usb.py)
 *   EP 0x01  — bulk OUT   (commands to device)
 *   EP 0x81  — bulk IN    (command responses)
 *   EP 0x82  — bulk IN    (raw image / large data)
 *   EP 0x83  — interrupt  (async device notifications)
 * --------------------------------------------------------------------- */
#define VFS009A_EP_CMD_OUT      0x01
#define VFS009A_EP_CMD_IN       0x81
#define VFS009A_EP_IMG_IN       0x82
#define VFS009A_EP_INT_IN       0x83

/* Buffer sizes */
#define VFS009A_CMD_BUF_SIZE    (4 * 1024)
#define VFS009A_RSP_BUF_SIZE    (100 * 1024)
#define VFS009A_IMG_BUF_SIZE    (1024 * 1024)
#define VFS009A_INT_BUF_SIZE    64

/* USB timeout in milliseconds */
#define VFS009A_USB_TIMEOUT_MS  15000

/* -----------------------------------------------------------------------
 * Protocol command bytes  (from spec.md / python-validity)
 * --------------------------------------------------------------------- */
#define VFS009A_CMD_ROM_INFO        0x01
#define VFS009A_CMD_CAPTURE         0x02
#define VFS009A_CMD_REBOOT          0x05
#define VFS009A_CMD_READ_HW_REG     0x07
#define VFS009A_CMD_WRITE_HW_REG    0x08
#define VFS009A_CMD_FWEXT_INFO      0x43  /* followed by 0x02 */
#define VFS009A_CMD_IDENTIFY_SENSOR 0x75
#define VFS009A_CMD_TLS_HANDSHAKE   0x44  /* 4-byte prefix for TLS frames */
#define VFS009A_CMD_PRG_STATUS      0x51

/* -----------------------------------------------------------------------
 * TLS constants  (from tls.py and spec.md)
 * --------------------------------------------------------------------- */

/* Cipher suite TLS_ECDH_ECDSA_WITH_AES_256_CBC_SHA */
#define VFS009A_TLS_CIPHER_SUITE    0xC005
/* TLS 1.2 record type bytes */
#define VFS009A_TLS_RT_HANDSHAKE    0x16
#define VFS009A_TLS_RT_CCS          0x14
#define VFS009A_TLS_RT_APPDATA      0x17
/* Custom prefix prepended before each client TLS message */
#define VFS009A_TLS_PREFIX          "\x44\x00\x00\x00"
#define VFS009A_TLS_PREFIX_LEN      4

/*
 * AES-256-CBC key/IV sizes
 */
#define VFS009A_AES_KEY_SIZE        32
#define VFS009A_AES_IV_SIZE         16
#define VFS009A_AES_BLOCK_SIZE      16

/* HMAC-SHA256 digest size */
#define VFS009A_HMAC_SIZE           32

/*
 * Pre-shared password used for key derivation.
 * Source: python-validity/validitysensor/tls.py `password_hardcoded`
 */
static const u8 vfs009a_password_hardcoded[32] = {
	0x71, 0x7c, 0xd7, 0x2d, 0x09, 0x62, 0xbc, 0x4a,
	0x28, 0x46, 0x13, 0x8d, 0xbb, 0x2c, 0x24, 0x19,
	0x25, 0x12, 0xa7, 0x64, 0x07, 0x06, 0x5f, 0x38,
	0x38, 0x46, 0x13, 0x9d, 0x4b, 0xec, 0x20, 0x33,
};

/*
 * Static ECDSA public key of the firmware (SECP256R1 / P-256).
 * Source: python-validity/validitysensor/tls.py `STATIC_KEY_ECDSA_DEV_PUB`
 * Used to verify the device's ECDH blob signature.
 */
static const u8 vfs009a_fw_pubkey_x[32] = {
	0xf7, 0x27, 0x65, 0x3b, 0x4e, 0x16, 0xce, 0x06,
	0x65, 0xa6, 0x89, 0x4d, 0x7f, 0x3a, 0x30, 0xd7,
	0xd0, 0xa0, 0xbe, 0x31, 0x0d, 0x12, 0x92, 0xa7,
	0x43, 0x67, 0x1f, 0xdf, 0x69, 0xf6, 0xa8, 0xd3,
};
static const u8 vfs009a_fw_pubkey_y[32] = {
	0xa8, 0x55, 0x38, 0xf8, 0xb6, 0xbe, 0xc5, 0x0d,
	0x6e, 0xef, 0x8b, 0xd5, 0xf4, 0xd0, 0x7a, 0x88,
	0x62, 0x43, 0xc5, 0x8b, 0x23, 0x93, 0x94, 0x8d,
	0xf7, 0x61, 0xa8, 0x47, 0x21, 0xa6, 0xca, 0x94,
};

/* -----------------------------------------------------------------------
 * TLS state machine
 * --------------------------------------------------------------------- */
enum vfs009a_tls_state {
	VFS009A_TLS_CLOSED = 0,
	VFS009A_TLS_HANDSHAKING,
	VFS009A_TLS_OPEN,
};

struct vfs009a_tls_ctx {
	enum vfs009a_tls_state  state;

	u8  client_random[32];
	u8  server_random[32];
	u8  master_secret[48];

	u8  sign_key[32];
	u8  validation_key[32];
	u8  encryption_key[32];
	u8  decryption_key[32];

	u8  iv_tx[VFS009A_AES_IV_SIZE];
	u8  iv_rx[VFS009A_AES_IV_SIZE];

	/* Handshake running hash (SHA-256) */
	struct shash_desc *hs_hash;
	/* host private TLS key (ECDH derived) */
	u8  priv_key_d[32];
	u8  pub_key_x[32];
	u8  pub_key_y[32];
	/* device's ECDH public key */
	u8  device_ecdh_x[32];
	u8  device_ecdh_y[32];
	/* cert blob received from flash */
	u8  *tls_cert;
	size_t tls_cert_len;
};

/* -----------------------------------------------------------------------
 * Per-device structure
 * --------------------------------------------------------------------- */
struct vfs009a_dev {
	struct usb_device   *udev;
	struct usb_interface *intf;

	/* Endpoints */
	struct usb_endpoint_descriptor *ep_cmd_out;
	struct usb_endpoint_descriptor *ep_cmd_in;
	struct usb_endpoint_descriptor *ep_img_in;
	struct usb_endpoint_descriptor *ep_int_in;

	/* Shared I/O buffers */
	u8  *cmd_buf;
	u8  *rsp_buf;
	u8  *img_buf;
	u8  *int_buf;

	/* Interrupt URB for async notifications */
	struct urb          *int_urb;
	struct completion    int_completion;
	u8   int_data[VFS009A_INT_BUF_SIZE];
	int  int_status;

	/* Serialise all USB transactions */
	struct mutex         lock;

	/* TLS session context */
	struct vfs009a_tls_ctx tls;

	/* char device */
	struct miscdevice    misc;
	bool                 misc_registered;

	/* State flags */
	bool    initialized;    /* static init seq done */
	bool    tls_ready;      /* TLS handshake done */

	/* Sensor info (from CMD_ROM_INFO) */
	u32     fw_timestamp;
	u32     fw_build;
	u8      fw_major;
	u8      fw_minor;
	u8      fw_product;

	/* Sensor type (from CMD_IDENTIFY_SENSOR) */
	u32     sensor_type;
	char    sensor_name[64];
};

/* -----------------------------------------------------------------------
 * Cross-file function declarations
 * --------------------------------------------------------------------- */

/* vfs009a_usb.c */
int  vfs009a_usb_cmd(struct vfs009a_dev *dev,
		     const void *out, size_t out_len,
		     void *in,  size_t in_max, size_t *in_len);
int  vfs009a_wait_interrupt(struct vfs009a_dev *dev,
			    u8 *buf, size_t buf_len, size_t *recv_len);
int  vfs009a_read_image(struct vfs009a_dev *dev,
			u8 *buf, size_t buf_max, size_t *recv_len);
int  vfs009a_usb_setup(struct vfs009a_dev *dev);
void vfs009a_usb_teardown(struct vfs009a_dev *dev);

/* vfs009a_init.c */
int  vfs009a_do_init(struct vfs009a_dev *dev);

/* vfs009a_tls.c */
int  vfs009a_tls_open(struct vfs009a_dev *dev);
int  vfs009a_tls_cmd(struct vfs009a_dev *dev,
		     const void *in, size_t in_len,
		     void *out, size_t out_max, size_t *out_len);
int  vfs009a_tls_app(struct vfs009a_dev *dev,
		     const void *in, size_t in_len,
		     void *out, size_t out_max, size_t *out_len);
void vfs009a_tls_close(struct vfs009a_dev *dev);

/* vfs009a_sensor.c */
int  vfs009a_get_rom_info(struct vfs009a_dev *dev);
int  vfs009a_identify_sensor(struct vfs009a_dev *dev);
int  vfs009a_set_led(struct vfs009a_dev *dev, bool on);

/* -----------------------------------------------------------------------
 * Debug helpers
 * --------------------------------------------------------------------- */
#define vfs009a_dbg(dev, fmt, ...) \
	dev_dbg(&(dev)->intf->dev, fmt, ##__VA_ARGS__)

#define vfs009a_info(dev, fmt, ...) \
	dev_info(&(dev)->intf->dev, fmt, ##__VA_ARGS__)

#define vfs009a_err(dev, fmt, ...) \
	dev_err(&(dev)->intf->dev, fmt, ##__VA_ARGS__)

#define vfs009a_warn(dev, fmt, ...) \
	dev_warn(&(dev)->intf->dev, fmt, ##__VA_ARGS__)

#endif /* _VFS009A_H */
