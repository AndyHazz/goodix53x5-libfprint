// End-to-end driver tests against a software sensor. No hardware needed.
//
// This links the real driver and the real libfprint core, and replaces only the
// libgusb device calls with an emulated 27c6:5385: it answers the wire
// protocol, performs the GTLS handshake (the PSK is all zeroes), encrypts
// synthetic ridge images and raises finger-down/finger-up events. USB transfers
// never leave the process, so a real sensor in the machine is not touched.
//
// The images are band-passed noise. They exercise the pipeline, but say nothing
// about matching accuracy on real fingers.
//
// Run with scripts/run-emulated-tests.sh.

#include "drivers_api.h"
#include "fpi-print.h"
#include "drivers/goodix53x5/goodix53x5-private.h"
#include "drivers/goodix53x5/goodix53x5-calibration.h"

#include <math.h>
#include <openssl/evp.h>
#include <string.h>

GType fpi_device_goodix53x5_get_type (void);

#define PRESS_DELAY_MS 5
#define FDT_IDLE  0x0100
#define FDT_EVENT 0x0060

/* ------------------------------------------------------------------ sensor */

typedef struct
{
  GTask   *task;
  guint8  *buffer;
  gsize    length;
  guint    timeout_id;
  gulong   cancel_id;
} PendingRead;

typedef struct
{
  /* transport */
  GByteArray   *rx;            /* message being received from the host */
  gsize         rx_expected;
  GQueue       *tx;            /* GBytes*, 64-byte chunks for the host */
  PendingRead  *pending;
  gboolean      claimed;
  gboolean      claim_fails;
  int           overlapping_reads;

  /* device state */
  GoodixGtlsCtx gtls;
  gboolean      down_armed, up_armed;
  gboolean      finger_down;
  int           finger, dx, dy;
  gboolean      blank;         /* finger present but no ridge detail */
  gboolean      psk_wrong;
  gboolean      late_sleep_ack;  /* hold the next sleep ACK back until the
                                  * command after it */
  gboolean      owes_sleep_ack;
  gboolean      stray_event;     /* raise a finger event after the next ACK */
  gint64        fdt_moving_until;
  guint         fdt_reads;
  guint         resets;
  guint         images;
  guint         live_frames;
  guint         clipped_frames;

  /* automatic user: touches when armed for down, lifts when armed for up */
  gboolean      auto_press;
  guint         auto_id;
  guint         presses;
  void          (*on_press) (guint n);
} Sensor;

static Sensor S;

static guint32
noise (guint32 x)
{
  x ^= x << 13;
  x ^= x >> 17;
  x ^= x << 5;
  return x;
}

/* Fixed sensor pattern, visible in both the reference and the live frame. */
static int
reference_pixel (int x, int y)
{
  return 1500 + (int) (noise (1 + x * 7919 + y * 104729) % 60);
}

/* A smooth random texture with ridge-like spacing, unique per finger. */
static double
finger_pixel (int finger, double x, double y)
{
  double v = 0;
  guint32 r = noise (0x9E3779B9u * (guint32) (finger + 1));

  for (int k = 0; k < 24; k++)
    {
      double angle, freq, phase;

      r = noise (r);
      angle = (r % 6283) / 1000.0;
      r = noise (r);
      freq = 2 * G_PI / (7.0 + (r % 500) / 100.0);
      r = noise (r);
      phase = (r % 6283) / 1000.0;
      v += sin (freq * (x * cos (angle) + y * sin (angle)) + phase);
    }
  return v / 5.0;
}

static void
queue_message (guint8 category, guint8 command, const guint8 *payload, gsize len)
{
  gsize msg_len, off;
  g_autofree guint8 *msg = goodix_proto_build_message (category, command, payload,
                                                       len, TRUE, &msg_len);

  for (off = 0; off < msg_len;)
    {
      guint8 *chunk = g_malloc0 (64);

      if (off == 0)
        {
          memcpy (chunk, msg, MIN (64, msg_len));
          off += 64;
        }
      else
        {
          chunk[0] = msg[0] | 1;
          memcpy (chunk + 1, msg + off, MIN (63, msg_len - off));
          off += 63;
        }
      g_queue_push_tail (S.tx, g_bytes_new_take (chunk, 64));
    }
}

static void
finish_read (GError *error)
{
  PendingRead *p = g_steal_pointer (&S.pending);
  GCancellable *cancellable = g_task_get_cancellable (p->task);

  g_clear_handle_id (&p->timeout_id, g_source_remove);
  if (p->cancel_id)
    g_signal_handler_disconnect (cancellable, p->cancel_id);

  if (error)
    {
      g_task_return_error (p->task, error);
    }
  else
    {
      g_autoptr(GBytes) chunk = g_queue_pop_head (S.tx);
      gsize n = MIN (p->length, g_bytes_get_size (chunk));

      memcpy (p->buffer, g_bytes_get_data (chunk, NULL), n);
      g_task_return_int (p->task, n);
    }
  g_object_unref (p->task);
  g_free (p);
}

static void
pump (void)
{
  if (S.pending && !g_queue_is_empty (S.tx))
    finish_read (NULL);
}

static void
fdt_message (guint8 command, guint16 value)
{
  guint8 payload[4 + GOODIX_FDT_BASE_LEN] = { 0, 0, 0xFF, 0x0F };

  for (int i = 0; i < GOODIX_FDT_BASE_LEN; i += 2)
    {
      payload[4 + i] = value & 0xFF;
      payload[5 + i] = value >> 8;
    }
  queue_message (3, command, payload, sizeof (payload));
}

static void
update_finger_events (void)
{
  if (S.down_armed && S.finger_down)
    {
      S.down_armed = FALSE;
      fdt_message (1, FDT_EVENT);
    }
  if (S.up_armed && !S.finger_down)
    {
      S.up_armed = FALSE;
      fdt_message (2, FDT_IDLE);
    }
  pump ();
}

static gboolean
auto_user (gpointer unused)
{
  S.auto_id = 0;
  if (S.down_armed)
    {
      if (S.on_press)
        S.on_press (S.presses);
      S.presses++;
      S.finger_down = TRUE;
    }
  else if (S.up_armed)
    {
      S.finger_down = FALSE;
    }
  update_finger_events ();
  return G_SOURCE_REMOVE;
}

static void
schedule_auto_user (void)
{
  if (S.auto_press && !S.auto_id)
    S.auto_id = g_timeout_add (PRESS_DELAY_MS, auto_user, NULL);
}

static void
put_u32 (guint8 *p, guint32 v)
{
  p[0] = v;
  p[1] = v >> 8;
  p[2] = v >> 16;
  p[3] = v >> 24;
}

/* The inverse of goodix_crypto_gtls_decrypt_sensor_data(). */
static void
send_image (gboolean live)
{
  const gsize plain_len = 5 + GOODIX_SENSOR_RAW12_BYTES + 4;
  g_autofree guint8 *raw = g_malloc0 (GOODIX_SENSOR_RAW12_BYTES);
  g_autofree guint8 *plain = g_malloc0 (plain_len);
  g_autofree guint8 *msg = g_malloc0 (8 + plain_len + 32);
  g_autofree guint8 *hmac_in = g_malloc (4 + 0x400);
  guint16 px[4];
  guint32 crc;
  gsize off = 0;

  if (live)
    S.live_frames++;

  for (int i = 0; i < GOODIX_SENSOR_PIXELS; i += 4)
    {
      guint8 *b = raw + i / 4 * 6;

      for (int k = 0; k < 4; k++)
        {
          int x = (i + k) % GOODIX_SENSOR_WIDTH, y = (i + k) / GOODIX_SENSOR_WIDTH;
          int v = reference_pixel (x, y);

          if (live && !S.blank)
            v += 300 + (int) (200 * finger_pixel (S.finger, x + S.dx, y + S.dy));
          px[k] = CLAMP (v, 0, 4000);
          if (live && S.live_frames <= S.clipped_frames && x < GOODIX_SENSOR_WIDTH / 2)
            px[k] = GOODIX_RAW12_CLIP;
        }
      b[0] = (px[0] >> 8) | ((px[1] & 0xF) << 4);
      b[1] = px[0] & 0xFF;
      b[3] = px[1] >> 4;
      b[5] = (px[2] >> 8) | ((px[3] & 0xF) << 4);
      b[2] = px[2] & 0xFF;
      b[4] = px[3] >> 4;
    }

  goodix_crypto_gea_decrypt (S.gtls.symmetric_key, raw, GOODIX_SENSOR_RAW12_BYTES,
                             plain + 5);
  crc = goodix_crypto_crc32_mpeg2 (plain + 5, GOODIX_SENSOR_RAW12_BYTES);
  plain[plain_len - 4] = crc >> 8;
  plain[plain_len - 3] = crc;
  plain[plain_len - 2] = crc >> 24;
  plain[plain_len - 1] = crc >> 16;

  put_u32 (msg, 0xAA01);
  put_u32 (msg + 4, 8 + plain_len + 32);
  for (int block = 0; block < 15; block++)
    {
      gsize n = block == 0 ? 0x3A7 : block == 14 ? plain_len - off : 0x3F0;

      if (block % 2 == 0)
        {
          memcpy (msg + 8 + off, plain + off, n);
        }
      else
        {
          EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new ();
          int out = 0;

          g_assert_true (EVP_EncryptInit_ex (ctx, EVP_aes_128_cbc (), NULL,
                                             S.gtls.symmetric_key,
                                             S.gtls.symmetric_iv));
          EVP_CIPHER_CTX_set_padding (ctx, 0);
          g_assert_true (EVP_EncryptUpdate (ctx, msg + 8 + off, &out,
                                            plain + off, n));
          EVP_CIPHER_CTX_free (ctx);
        }
      off += n;
    }

  put_u32 (hmac_in, S.gtls.hmac_server_counter++);
  memcpy (hmac_in + 4, plain + plain_len - 0x400, 0x400);
  goodix_crypto_hmac_sha256 (S.gtls.hmac_key, 32, hmac_in, 4 + 0x400,
                             msg + 8 + plain_len);
  S.images++;
  queue_message (2, 0, msg, 8 + plain_len + 32);
}

static void
handle_mcu (const guint8 *payload)
{
  guint32 type = payload[0] | payload[1] << 8;
  guint8 data[64] = { 0 };
  g_autofree guint8 *out = NULL;
  gsize out_len;

  if (type == 0xFF01)
    {
      static const guint8 psk[GOODIX_PSK_LEN];

      goodix_crypto_gtls_init (&S.gtls, psk);
      memcpy (S.gtls.client_random, payload + 8, 32);
      memset (S.gtls.server_random, 0x5A, 32);
      goodix_crypto_gtls_derive_keys (&S.gtls);
      goodix_crypto_gtls_verify_identity (&S.gtls);
      S.gtls.hmac_server_counter = S.gtls.hmac_server_counter_init;
      memcpy (data, S.gtls.server_random, 32);
      memcpy (data + 32, S.gtls.client_identity, 32);
      goodix_proto_build_mcu_message (0xFF02, data, 64, &out, &out_len);
    }
  else
    {
      g_assert_cmpint (type, ==, 0xFF03);
      g_assert_cmpmem (payload + 8, 32, S.gtls.client_identity, 32);
      goodix_proto_build_mcu_message (0xFF04, data, 4, &out, &out_len);
    }
  queue_message (0xD, 1, out, out_len);
}

static void
handle_message (const guint8 *msg, gsize len)
{
  const guint8 *payload = msg + 3;
  guint8 ack[2] = { msg[0], 0x01 };
  guint8 ok = 1;

  g_assert_true (goodix_proto_validate_checksum (msg, len));
  if (msg[0] == 0x60 && S.late_sleep_ack)
    {
      S.late_sleep_ack = FALSE;
      S.owes_sleep_ack = TRUE;
      return;
    }
  if (S.owes_sleep_ack)
    {
      S.owes_sleep_ack = FALSE;
      queue_message (0xB, 0, (const guint8 *) "\x60\x01", 2);
    }
  queue_message (0xB, 0, ack, 2);
  if (S.stray_event)
    {
      S.stray_event = FALSE;
      fdt_message (1, FDT_EVENT);
    }

  switch (msg[0])
    {
    case 0x00: /* ping */
    case 0x60: /* sleep */
      break;

    case 0xA2: /* reset */
      S.resets++;
      S.down_armed = S.up_armed = FALSE;
      break;

    case 0xA8: /* firmware version */
      queue_message (0xA, 4, (const guint8 *) "EMULATED_HTK32", 15);
      break;

    case 0x82: /* chip id */
      queue_message (8, 1, (const guint8 *) "\x0c\xa1\x00\x22", 4);
      break;

    case 0xA6: /* OTP */
      {
        guint8 otp[32] = { 0 }, hashed[31];

        otp[17] = 0x92 & 0x3E;
        otp[22] = 0x82;
        otp[23] = 0x91;
        otp[31] = 0xBF;
        memcpy (hashed, otp, 25);
        memcpy (hashed + 25, otp + 26, 6);
        otp[25] = goodix_device_compute_otp_hash (hashed, 31);
        queue_message (0xA, 3, otp, 32);
      }
      break;

    case 0xE4: /* production read: PSK hash */
      {
        static const guint8 psk[GOODIX_PSK_LEN];
        guint8 reply[41] = { 0, 0x03, 0xB0, 0, 0, 32 };
        gsize n = 32;
        g_autoptr(GChecksum) sha = g_checksum_new (G_CHECKSUM_SHA256);

        g_checksum_update (sha, psk, sizeof (psk));
        g_checksum_get_digest (sha, reply + 9, &n);
        if (S.psk_wrong)
          reply[9] ^= 0xFF;
        queue_message (0xE, 2, reply, sizeof (reply));
      }
      break;

    case 0xE2: /* production write */
      S.psk_wrong = FALSE;
      ok = 0;
      queue_message (0xE, 1, &ok, 1);
      break;

    case 0xD2:
      handle_mcu (payload);
      break;

    case 0x90: /* config */
      queue_message (9, 0, &ok, 1);
      break;

    case 0xAE: /* EC power */
      queue_message (0xA, 7, &ok, 1);
      break;

    case 0x36: /* manual FDT */
      S.fdt_reads++;
      if (g_get_monotonic_time () < S.fdt_moving_until)
        fdt_message (3, FDT_IDLE + 0x80 * (S.fdt_reads % 2));
      else
        fdt_message (3, FDT_IDLE);
      break;

    case 0x32: /* arm finger-down */
      S.down_armed = TRUE;
      schedule_auto_user ();
      break;

    case 0x34: /* arm finger-up */
      S.up_armed = TRUE;
      schedule_auto_user ();
      break;

    case 0x20: /* image: bit 7 of the op code is TX-off */
      send_image ((payload[0] & 0x80) == 0);
      break;

    default:
      g_error ("emulator: unhandled command 0x%02x", msg[0]);
    }

  if (!S.auto_press)
    update_finger_events ();
}

static void
host_wrote (const guint8 *data, gsize len)
{
  for (gsize off = 0; off < len; off += 64)
    {
      if (S.rx->len == 0)
        {
          S.rx_expected = 3 + (data[off + 1] | data[off + 2] << 8);
          g_byte_array_append (S.rx, data + off, 64);
        }
      else
        {
          g_byte_array_append (S.rx, data + off + 1, 63);
        }
      if (S.rx->len >= S.rx_expected)
        {
          handle_message (S.rx->data, S.rx_expected);
          g_byte_array_set_size (S.rx, 0);
        }
    }
}

static void
sensor_reset (void)
{
  g_clear_handle_id (&S.auto_id, g_source_remove);
  g_assert_null (S.pending);
  if (S.tx)
    g_queue_free_full (S.tx, (GDestroyNotify) g_bytes_unref);
  if (S.rx)
    g_byte_array_unref (S.rx);
  memset (&S, 0, sizeof (S));
  S.tx = g_queue_new ();
  S.rx = g_byte_array_new ();
}

/* --------------------------------------------- libgusb calls, overridden */

gboolean
g_usb_device_open (GUsbDevice *d, GError **e)
{
  return TRUE;
}

gboolean
g_usb_device_close (GUsbDevice *d, GError **e)
{
  return TRUE;
}

gboolean
g_usb_device_reset (GUsbDevice *d, GError **e)
{
  g_queue_clear_full (S.tx, (GDestroyNotify) g_bytes_unref);
  g_byte_array_set_size (S.rx, 0);
  S.owes_sleep_ack = FALSE;
  S.down_armed = S.up_armed = FALSE;
  return TRUE;
}

gboolean
g_usb_device_claim_interface (GUsbDevice *d, gint i,
                              GUsbDeviceClaimInterfaceFlags f, GError **e)
{
  if (S.claim_fails)
    {
      g_set_error_literal (e, G_USB_DEVICE_ERROR, G_USB_DEVICE_ERROR_BUSY, "busy");
      return FALSE;
    }
  S.claimed = TRUE;
  return TRUE;
}

gboolean
g_usb_device_release_interface (GUsbDevice *d, gint i,
                                GUsbDeviceClaimInterfaceFlags f, GError **e)
{
  if (!S.claimed)
    {
      g_set_error_literal (e, G_USB_DEVICE_ERROR, G_USB_DEVICE_ERROR_INTERNAL,
                           "interface not claimed");
      return FALSE;
    }
  S.claimed = FALSE;
  return TRUE;
}

/* Used when libfprint configures wakeup; bus 250 does not exist in sysfs. */
guint8
g_usb_device_get_bus (GUsbDevice *d)
{
  return 250;
}

guint8
g_usb_device_get_port_number (GUsbDevice *d)
{
  return 1;
}

GUsbDevice *
g_usb_device_get_parent (GUsbDevice *d)
{
  if (g_object_get_data (G_OBJECT (d), "is-root"))
    return NULL;

  GUsbDevice *root = g_object_new (G_USB_TYPE_DEVICE, NULL);
  g_object_set_data (G_OBJECT (root), "is-root", root);
  return root;
}

static gboolean
read_timed_out (gpointer unused)
{
  S.pending->timeout_id = 0;
  finish_read (g_error_new_literal (G_USB_DEVICE_ERROR,
                                    G_USB_DEVICE_ERROR_TIMED_OUT, "timed out"));
  return G_SOURCE_REMOVE;
}

static gboolean
read_cancelled_idle (gpointer task)
{
  if (S.pending && S.pending->task == task)
    {
      GCancellable *c = g_task_get_cancellable (task);

      g_signal_handler_disconnect (c, S.pending->cancel_id);
      S.pending->cancel_id = 0;
      finish_read (g_error_new_literal (G_IO_ERROR, G_IO_ERROR_CANCELLED,
                                        "Operation was cancelled"));
    }
  return G_SOURCE_REMOVE;
}

static void
read_cancelled (GCancellable *c, gpointer task)
{
  g_idle_add_full (G_PRIORITY_DEFAULT, read_cancelled_idle, g_object_ref (task),
                   g_object_unref);
}

void
g_usb_device_bulk_transfer_async (GUsbDevice *d, guint8 endpoint, guint8 *data,
                                  gsize length, guint timeout,
                                  GCancellable *cancellable,
                                  GAsyncReadyCallback callback, gpointer user_data)
{
  GTask *task = g_task_new (d, cancellable, callback, user_data);

  g_task_set_check_cancellable (task, FALSE);

  if ((endpoint & 0x80) == 0)
    {
      host_wrote (data, length);
      g_task_return_int (task, length);
      g_object_unref (task);
      return;
    }

  if (S.pending)
    {
      S.overlapping_reads++;
      g_task_return_new_error (task, G_USB_DEVICE_ERROR, G_USB_DEVICE_ERROR_IO,
                               "overlapping read");
      g_object_unref (task);
      return;
    }

  S.pending = g_new0 (PendingRead, 1);
  S.pending->task = task;
  S.pending->buffer = data;
  S.pending->length = length;
  if (timeout)
    S.pending->timeout_id = g_timeout_add (timeout, read_timed_out, NULL);
  if (cancellable)
    S.pending->cancel_id = g_signal_connect (cancellable, "cancelled",
                                             G_CALLBACK (read_cancelled), task);
  pump ();
}

gssize
g_usb_device_bulk_transfer_finish (GUsbDevice *d, GAsyncResult *res, GError **e)
{
  return g_task_propagate_int (G_TASK (res), e);
}

/* ----------------------------------------------------------------- helpers */

typedef struct
{
  GAsyncResult *result;
  gboolean      reported;
  gboolean      finger_was_down_at_report;
  FpPrint      *match;
  GError       *report_error;
  guint         enroll_retries;
} Op;

static void
op_clear (Op *op)
{
  g_clear_object (&op->result);
  g_clear_object (&op->match);
  g_clear_error (&op->report_error);
  memset (op, 0, sizeof (*op));
}

static void
op_done (GObject *src, GAsyncResult *res, gpointer op)
{
  ((Op *) op)->result = g_object_ref (res);
}

static void
op_match (FpDevice *dev, FpPrint *match, FpPrint *print, gpointer data, GError *error)
{
  Op *op = data;

  op->reported = TRUE;
  op->finger_was_down_at_report = S.finger_down;
  if (match)
    op->match = g_object_ref (match);
  if (error)
    op->report_error = g_error_copy (error);
}

static void
op_progress (FpDevice *dev, gint stage, FpPrint *print, gpointer data, GError *error)
{
  if (error)
    ((Op *) data)->enroll_retries++;
}

static gboolean
set_flag (gpointer flag)
{
  *(gboolean *) flag = TRUE;
  return G_SOURCE_REMOVE;
}

/* Run the main loop until *cond is non-NULL/TRUE; FALSE on a 60 s hang. */
#define WAIT_FOR(cond)                                                         \
  G_STMT_START {                                                               \
      gboolean expired_ = FALSE;                                               \
      guint id_ = g_timeout_add_seconds (60, set_flag, &expired_);             \
      while (!(cond) && !expired_)                                             \
        g_main_context_iteration (NULL, TRUE);                                 \
      if (!expired_)                                                           \
        g_source_remove (id_);                                                 \
      if (expired_)                                                            \
        g_error ("%s:%d: timed out waiting for " #cond, __FILE__, __LINE__);   \
  } G_STMT_END

static void
run_for (guint ms)
{
  gboolean expired = FALSE;

  g_timeout_add (ms, set_flag, &expired);
  while (!expired)
    g_main_context_iteration (NULL, TRUE);
}

static FpDevice *
device_new (void)
{
  g_autoptr(GUsbDevice) usb = g_object_new (G_USB_TYPE_DEVICE, NULL);

  return g_object_new (fpi_device_goodix53x5_get_type (),
                       "fpi-usb-device", usb, "fpi-driver-data", (guint64) 0, NULL);
}

static gboolean
device_open (FpDevice *dev, GError **error)
{
  Op op = { 0 };
  gboolean ok;

  fp_device_open (dev, NULL, op_done, &op);
  WAIT_FOR (op.result);
  ok = fp_device_open_finish (dev, op.result, error);
  op_clear (&op);
  return ok;
}

static void
device_close (FpDevice *dev)
{
  g_autoptr(GError) error = NULL;
  Op op = { 0 };

  fp_device_close (dev, NULL, op_done, &op);
  WAIT_FOR (op.result);
  fp_device_close_finish (dev, op.result, &error);
  g_assert_no_error (error);
  op_clear (&op);
}

static void
vary_placement (guint n)
{
  S.dx = (n * 5) % 12;
  S.dy = (n * 7) % 10;
}

static FpPrint *
enroll (FpDevice *dev, int finger, Op *op)
{
  g_autoptr(GError) error = NULL;
  FpPrint *print;

  S.finger = finger;
  S.auto_press = TRUE;
  if (!S.on_press)
    S.on_press = vary_placement;
  fp_device_enroll (dev, fp_print_new (dev), NULL, op_progress, op, NULL, op_done, op);
  WAIT_FOR (op->result);
  print = fp_device_enroll_finish (dev, op->result, &error);
  g_assert_no_error (error);
  S.auto_press = FALSE;
  S.on_press = NULL;
  g_clear_handle_id (&S.auto_id, g_source_remove);
  return print;
}

static gboolean
verify_finish (FpDevice *dev, Op *op, GError **error)
{
  gboolean match = FALSE;

  WAIT_FOR (op->result);
  fp_device_verify_finish (dev, op->result, &match, NULL, error);
  return match;
}

static gboolean
verify (FpDevice *dev, FpPrint *print, int finger, GError **error)
{
  Op op = { 0 };
  gboolean match;

  S.finger = finger;
  S.auto_press = TRUE;
  fp_device_verify (dev, print, NULL, op_match, &op, NULL, op_done, &op);
  match = verify_finish (dev, &op, error);
  S.auto_press = FALSE;
  op_clear (&op);
  return match;
}

#define SETUP()                                                                \
  g_autoptr(GError) error = NULL;                                              \
  g_autoptr(FpDevice) dev = NULL;                                              \
  sensor_reset ();                                                             \
  dev = device_new ()

/* ------------------------------------------------------------------- tests */

static void
test_open_close (void)
{
  SETUP ();
  g_assert_true (device_open (dev, &error));
  g_assert_no_error (error);
  g_assert_cmpuint (S.fdt_reads, ==, 2);
  device_close (dev);
  g_assert_false (S.claimed);
}

static void
test_open_writes_psk (void)
{
  SETUP ();
  S.psk_wrong = TRUE;
  g_assert_true (device_open (dev, &error));
  g_assert_no_error (error);
  g_assert_false (S.psk_wrong);
  device_close (dev);
}

/* A finger moving on the sensor while it opens: readings settle after 100 ms. */
static void
test_open_fdt_settles (void)
{
  SETUP ();
  S.fdt_moving_until = g_get_monotonic_time () + 100 * 1000;
  g_test_expect_message ("libfprint-goodix53x5", G_LOG_LEVEL_WARNING,
                         "Open FDT validation unstable*");
  g_assert_true (device_open (dev, &error));
  g_assert_no_error (error);
  g_test_assert_expected_messages ();
  device_close (dev);
}

/* Readings that never settle must still fail, after a bounded wait. */
static void
test_open_fdt_never_settles (void)
{
  SETUP ();
  S.fdt_moving_until = G_MAXINT64;
  for (int i = 0; i < 2; i++)
    g_test_expect_message ("libfprint-goodix53x5", G_LOG_LEVEL_WARNING,
                           "Open FDT validation unstable*");
  g_test_expect_message ("libfprint-goodix53x5", G_LOG_LEVEL_WARNING,
                         "Device open failed*");
  g_assert_false (device_open (dev, &error));
  g_assert_error (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_GENERAL);
  g_test_assert_expected_messages ();
  g_assert_false (S.claimed);
}

static void
test_enroll_verify_identify (void)
{
  g_autoptr(FpPrint) one = NULL;
  g_autoptr(FpPrint) two = NULL;
  g_autoptr(GPtrArray) gallery = g_ptr_array_new ();
  Op op = { 0 };

  SETUP ();
  g_assert_true (device_open (dev, &error));
  one = enroll (dev, 1, &op);
  g_assert_cmpuint (op.enroll_retries, ==, 0);
  op_clear (&op);
  two = enroll (dev, 2, &op);
  op_clear (&op);

  S.dx = 3;
  S.dy = 2;
  g_assert_true (verify (dev, one, 1, &error));
  g_assert_no_error (error);
  g_assert_false (verify (dev, one, 2, &error));
  g_assert_no_error (error);
  g_assert_false (verify (dev, one, 3, &error));
  g_assert_no_error (error);

  g_ptr_array_add (gallery, one);
  g_ptr_array_add (gallery, two);
  S.finger = 2;
  S.auto_press = TRUE;
  fp_device_identify (dev, gallery, NULL, op_match, &op, NULL, op_done, &op);
  WAIT_FOR (op.result);
  g_assert_true (fp_device_identify_finish (dev, op.result, NULL, NULL, &error));
  g_assert_no_error (error);
  g_assert_true (op.match == two);
  op_clear (&op);
  device_close (dev);
  g_assert_cmpint (S.overlapping_reads, ==, 0);
}

static void
test_capture_burst (void)
{
  g_autoptr(FpPrint) print = NULL;
  Op op = { 0 };

  SETUP ();
  g_assert_true (device_open (dev, &error));
  print = enroll (dev, 1, &op);
  op_clear (&op);

  /* Two partial frames followed by four usable ones. */
  S.live_frames = 0;
  S.clipped_frames = 2;
  g_assert_true (verify (dev, print, 1, &error));
  g_assert_no_error (error);
  g_assert_cmpuint (S.live_frames, ==, 6);

  /* A partial touch must terminate with a retry, even before lift. */
  S.live_frames = 0;
  S.clipped_frames = 20;
  S.finger_down = FALSE;
  fp_device_verify (dev, print, NULL, op_match, &op, NULL, op_done, &op);
  WAIT_FOR (S.down_armed);
  S.finger_down = TRUE;
  update_finger_events ();
  WAIT_FOR (S.up_armed);
  g_assert_cmpuint (S.live_frames, ==, 11);
  g_assert_true (op.finger_was_down_at_report);
  g_assert_error (op.report_error, FP_DEVICE_RETRY, FP_DEVICE_RETRY_CENTER_FINGER);
  S.finger_down = FALSE;
  update_finger_events ();
  g_assert_false (verify_finish (dev, &op, &error));
  op_clear (&op);
  device_close (dev);
}

/* Blank captures are retried and do not count as enrolment stages. */
static void
blank_every_third (guint n)
{
  vary_placement (n);
  S.blank = n % 3 == 1;
}

static void
test_enroll_retries_blank (void)
{
  g_autoptr(FpPrint) print = NULL;
  Op op = { 0 };

  SETUP ();
  g_assert_true (device_open (dev, &error));
  S.on_press = blank_every_third;
  print = enroll (dev, 1, &op);
  g_assert_cmpuint (op.enroll_retries, >, 0);
  op_clear (&op);
  S.blank = FALSE;
  g_assert_true (verify (dev, print, 1, &error));
  g_assert_no_error (error);
  device_close (dev);
}

/* The "lift your finger" retry must reach the user while the finger is still
 * down, as a plain no-match already does. */
static void
check_prompt_report (gboolean blank)
{
  g_autoptr(FpPrint) print = NULL;
  Op op = { 0 };

  SETUP ();
  g_assert_true (device_open (dev, &error));
  print = enroll (dev, 1, &op);
  op_clear (&op);

  S.blank = blank;
  S.finger = 9;
  fp_device_verify (dev, print, NULL, op_match, &op, NULL, op_done, &op);
  WAIT_FOR (S.down_armed);
  S.finger_down = TRUE;
  update_finger_events ();
  WAIT_FOR (S.up_armed);
  run_for (20);
  g_assert_true (op.reported);
  g_assert_true (op.finger_was_down_at_report);
  g_assert_null (op.result);
  S.finger_down = FALSE;
  update_finger_events ();
  g_assert_false (verify_finish (dev, &op, &error));
  if (blank)
    g_assert_error (op.report_error, FP_DEVICE_RETRY, FP_DEVICE_RETRY_REMOVE_FINGER);
  else
    g_assert_no_error (error);
  op_clear (&op);
  device_close (dev);
}

static void
test_no_match_reported_before_lift (void)
{
  check_prompt_report (FALSE);
}

static void
test_retry_reported_before_lift (void)
{
  check_prompt_report (TRUE);
}

/* Cancelling a finger wait leaves the sensor armed. A touch before the next
 * attempt queues a finger-down event nobody asked for; the next attempt must
 * cope without the device being closed first. */
static void
test_touch_after_cancel (void)
{
  g_autoptr(GCancellable) cancel = g_cancellable_new ();
  g_autoptr(FpPrint) print = NULL;
  Op op = { 0 };

  SETUP ();
  g_assert_true (device_open (dev, &error));
  print = enroll (dev, 1, &op);
  op_clear (&op);

  fp_device_verify (dev, print, cancel, op_match, &op, NULL, op_done, &op);
  WAIT_FOR (S.down_armed && S.pending);
  g_cancellable_cancel (cancel);
  verify_finish (dev, &op, &error);
  g_assert_error (error, G_IO_ERROR, G_IO_ERROR_CANCELLED);
  g_clear_error (&error);
  op_clear (&op);

  S.finger_down = TRUE;
  update_finger_events ();
  S.finger_down = FALSE;

  g_assert_true (verify (dev, print, 1, &error));
  g_assert_no_error (error);
  device_close (dev);
}

/* A reply that does not belong to the current command fails that attempt, but
 * must not poison every later one. */
static void
test_recovers_after_protocol_error (void)
{
  g_autoptr(FpPrint) print = NULL;
  guint8 junk[2] = { 0x44, 0x01 };
  Op op = { 0 };

  SETUP ();
  g_assert_true (device_open (dev, &error));
  print = enroll (dev, 1, &op);
  op_clear (&op);

  queue_message (0xB, 0, junk, 2);
  verify (dev, print, 1, &error);
  g_assert_error (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_PROTO);
  g_clear_error (&error);

  g_assert_true (verify (dev, print, 1, &error));
  g_assert_no_error (error);
  device_close (dev);
}

/* The same event can land between a command's ACK and its data. */
static void
test_stray_event_before_data (void)
{
  g_autoptr(FpPrint) print = NULL;
  Op op = { 0 };

  SETUP ();
  g_assert_true (device_open (dev, &error));
  print = enroll (dev, 1, &op);
  op_clear (&op);

  S.stray_event = TRUE;
  g_assert_true (verify (dev, print, 1, &error));
  g_assert_no_error (error);
  device_close (dev);
}

/* A match counts even if putting the sensor to sleep then fails, but the late
 * reply must not break the next attempt. */
static void
test_recovers_after_failed_cleanup (void)
{
  g_autoptr(FpPrint) print = NULL;
  Op op = { 0 };

  SETUP ();
  g_assert_true (device_open (dev, &error));
  print = enroll (dev, 1, &op);
  op_clear (&op);

  S.late_sleep_ack = TRUE;
  g_test_expect_message ("libfprint-goodix53x5", G_LOG_LEVEL_WARNING,
                         "Post-match cleanup error*");
  g_assert_true (verify (dev, print, 1, &error));
  g_assert_no_error (error);
  g_test_assert_expected_messages ();

  g_assert_true (verify (dev, print, 1, &error));
  g_assert_no_error (error);
  device_close (dev);
}

/* Other drivers for this sensor use the same driver id with another print
 * format. Such prints must be skipped. */
static void
test_foreign_prints (void)
{
  const char *formats[] = {
    "(uint32 1, uint32 2, uint32 3, uint32 4, 'x', [byte 1, 2, 3])",
    "[byte 1, 2, 3]",
    "uint32 7",
  };
  g_autoptr(FpPrint) one = NULL;
  Op op = { 0 };

  SETUP ();
  g_assert_true (device_open (dev, &error));
  one = enroll (dev, 1, &op);
  op_clear (&op);

  for (guint i = 0; i < G_N_ELEMENTS (formats); i++)
    {
      g_autoptr(FpPrint) foreign = g_object_ref_sink (fp_print_new (dev));
      g_autoptr(GPtrArray) gallery = g_ptr_array_new ();

      fpi_print_set_type (foreign, FPI_PRINT_RAW);
      g_object_set (foreign, "fpi-data",
                    g_variant_new_parsed (formats[i]), NULL);

      g_ptr_array_add (gallery, one);
      g_ptr_array_add (gallery, foreign);
      S.finger = 2;
      S.auto_press = TRUE;
      fp_device_identify (dev, gallery, NULL, op_match, &op, NULL, op_done, &op);
      WAIT_FOR (op.result);
      g_assert_true (fp_device_identify_finish (dev, op.result, NULL, NULL, &error));
      g_assert_no_error (error);
      g_assert_null (op.match);
      op_clear (&op);

      /* fprintd identifies before enrolling, to spot duplicates. An error here
       * would stop the user enrolling a usable print. */
      g_ptr_array_remove (gallery, one);
      g_test_expect_message ("libfprint-goodix53x5", G_LOG_LEVEL_WARNING,
                             "None of the stored prints*");
      fp_device_identify (dev, gallery, NULL, op_match, &op, NULL, op_done, &op);
      WAIT_FOR (op.result);
      g_assert_true (fp_device_identify_finish (dev, op.result, NULL, NULL, &error));
      g_assert_no_error (error);
      g_assert_null (op.match);
      g_test_assert_expected_messages ();
      op_clear (&op);

      verify (dev, foreign, 1, &error);
      g_assert_error (error, FP_DEVICE_ERROR, FP_DEVICE_ERROR_DATA_INVALID);
      g_clear_error (&error);
    }
  device_close (dev);
}

static void
suspend_device (FpDevice *dev, Op *op)
{
  fp_device_suspend (dev, NULL, op_done, op);
}

static void
resume_device (FpDevice *dev)
{
  Op op = { 0 };

  fp_device_resume (dev, NULL, op_done, &op);
  WAIT_FOR (op.result);
  op_clear (&op);
}

static void
test_suspend_while_waiting (void)
{
  g_autoptr(FpPrint) print = NULL;
  Op op = { 0 }, sleep_op = { 0 };

  SETUP ();
  g_assert_true (device_open (dev, &error));
  print = enroll (dev, 1, &op);
  op_clear (&op);

  fp_device_verify (dev, print, NULL, op_match, &op, NULL, op_done, &op);
  WAIT_FOR (S.down_armed && S.pending);
  suspend_device (dev, &sleep_op);
  WAIT_FOR (sleep_op.result);
  verify_finish (dev, &op, &error);
  g_assert_nonnull (error);
  g_clear_error (&error);
  op_clear (&op);
  op_clear (&sleep_op);
  resume_device (dev);

  g_assert_true (verify (dev, print, 1, &error));
  g_assert_no_error (error);
  device_close (dev);
}

/* Suspend lands between blocking reads (here, while the reference frame is
 * being captured), then the system resumes. */
static void
test_suspend_mid_capture (void)
{
  g_autoptr(FpPrint) print = NULL;
  Op op = { 0 }, sleep_op = { 0 };
  guint images;

  SETUP ();
  g_assert_true (device_open (dev, &error));
  print = enroll (dev, 1, &op);
  op_clear (&op);

  images = S.images;
  fp_device_verify (dev, print, NULL, op_match, &op, NULL, op_done, &op);
  WAIT_FOR (S.images > images);
  suspend_device (dev, &sleep_op);
  WAIT_FOR (sleep_op.result);
  op_clear (&sleep_op);
  run_for (50);
  resume_device (dev);
  run_for (50);
  g_assert_cmpint (S.overlapping_reads, ==, 0);

  if (!op.result)
    {
      S.finger = 1;
      S.finger_down = TRUE;
      update_finger_events ();
    }
  verify_finish (dev, &op, &error);
  g_clear_error (&error);
  op_clear (&op);
  S.finger_down = FALSE;

  g_assert_true (verify (dev, print, 1, &error));
  g_assert_no_error (error);
  device_close (dev);
}

/* Suspend lands after the driver has finished but before libfprint has handed
 * the result back, so nothing is left running to complete it later. */
static void
test_suspend_after_result (void)
{
  g_autoptr(FpPrint) print = NULL;
  Op op = { 0 }, sleep_op = { 0 };

  SETUP ();
  g_assert_true (device_open (dev, &error));
  print = enroll (dev, 1, &op);
  op_clear (&op);

  S.finger = 1;
  S.auto_press = TRUE;
  fp_device_verify (dev, print, NULL, op_match, &op, NULL, op_done, &op);
  WAIT_FOR (FPI_DEVICE_GOODIX53X5 (dev)->task_ssm == NULL);
  g_assert_null (op.result);
  suspend_device (dev, &sleep_op);
  WAIT_FOR (sleep_op.result);
  op_clear (&sleep_op);
  g_assert_true (verify_finish (dev, &op, &error));
  g_assert_no_error (error);
  op_clear (&op);
  resume_device (dev);

  g_assert_true (verify (dev, print, 1, &error));
  g_assert_no_error (error);
  device_close (dev);
}

/* A second suspend during the reinitialisation after the first one means the
 * device must be reinitialised yet again. */
static void
test_suspend_during_reinit (void)
{
  g_autoptr(FpPrint) print = NULL;
  Op op = { 0 }, sleep_op = { 0 };
  guint resets;

  SETUP ();
  g_assert_true (device_open (dev, &error));
  print = enroll (dev, 1, &op);
  op_clear (&op);

  FPI_DEVICE_GOODIX53X5 (dev)->needs_reinit = TRUE;
  resets = S.resets;
  fp_device_verify (dev, print, NULL, op_match, &op, NULL, op_done, &op);
  WAIT_FOR (S.resets > resets);
  suspend_device (dev, &sleep_op);
  WAIT_FOR (sleep_op.result);
  verify_finish (dev, &op, &error);
  g_assert_nonnull (error);
  g_clear_error (&error);
  op_clear (&op);
  op_clear (&sleep_op);
  resume_device (dev);

  resets = S.resets;
  g_assert_true (verify (dev, print, 1, &error));
  g_assert_no_error (error);
  g_assert_cmpuint (S.resets, >, resets);
  device_close (dev);
}

/* A failed reinitialisation leaves the interface unclaimed; closing the device
 * afterwards must still work. */
static void
test_close_after_failed_reinit (void)
{
  g_autoptr(FpPrint) print = NULL;
  Op op = { 0 }, sleep_op = { 0 };

  SETUP ();
  g_assert_true (device_open (dev, &error));
  print = enroll (dev, 1, &op);
  op_clear (&op);

  fp_device_verify (dev, print, NULL, op_match, &op, NULL, op_done, &op);
  WAIT_FOR (S.down_armed && S.pending);
  suspend_device (dev, &sleep_op);
  WAIT_FOR (sleep_op.result);
  verify_finish (dev, &op, &error);
  g_clear_error (&error);
  op_clear (&op);
  op_clear (&sleep_op);
  resume_device (dev);

  S.claim_fails = TRUE;
  verify (dev, print, 1, &error);
  g_assert_nonnull (error);
  device_close (dev);
}

int
main (int argc, char **argv)
{
  g_test_init (&argc, &argv, NULL);

#define ADD(name) g_test_add_func ("/goodix53x5/" #name, test_ ## name)
  ADD (open_close);
  ADD (open_writes_psk);
  ADD (open_fdt_settles);
  ADD (open_fdt_never_settles);
  ADD (enroll_verify_identify);
  ADD (capture_burst);
  ADD (enroll_retries_blank);
  ADD (no_match_reported_before_lift);
  ADD (retry_reported_before_lift);
  ADD (touch_after_cancel);
  ADD (stray_event_before_data);
  ADD (recovers_after_protocol_error);
  ADD (recovers_after_failed_cleanup);
  ADD (foreign_prints);
  ADD (suspend_while_waiting);
  ADD (suspend_mid_capture);
  ADD (suspend_after_result);
  ADD (suspend_during_reinit);
  ADD (close_after_failed_reinit);

  return g_test_run ();
}
