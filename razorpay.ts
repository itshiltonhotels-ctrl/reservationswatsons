// Supabase Edge Function: razorpay
// Handles online payment for guest bookings. Deploy with "Verify JWT" turned OFF.
// Secrets needed (Edge Functions > Secrets):
//   RAZORPAY_KEY_ID, RAZORPAY_KEY_SECRET, RAZORPAY_WEBHOOK_SECRET
import { createClient } from "npm:@supabase/supabase-js@2";

const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Headers": "authorization, x-client-info, apikey, content-type, x-razorpay-signature",
  "Access-Control-Allow-Methods": "POST, OPTIONS",
};
const json = (b: unknown, s = 200) =>
  new Response(JSON.stringify(b), { status: s, headers: { ...cors, "Content-Type": "application/json" } });

const FEE = 50, MAXPAX = 8;
// Extra people who get a copy of the outlet booking email
const CC: Record<string, string[]> = { koc: ["afnbmgr.kochi@shiltonhotels.com"] };
const KEY_ID = Deno.env.get("RAZORPAY_KEY_ID") || "";
const KEY_SECRET = Deno.env.get("RAZORPAY_KEY_SECRET") || "";
const WH_SECRET = Deno.env.get("RAZORPAY_WEBHOOK_SECRET") || "";

async function hmac(secret: string, data: string) {
  const k = await crypto.subtle.importKey("raw", new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const s = await crypto.subtle.sign("HMAC", k, new TextEncoder().encode(data));
  return [...new Uint8Array(s)].map((x) => x.toString(16).padStart(2, "0")).join("");
}
const same = (a: string, b: string) => a.length === b.length && a.split("").every((c, i) => c === b[i]);

Deno.serve(async (req) => {
  if (req.method === "OPTIONS") return new Response("ok", { headers: cors });
  try {
    const db = createClient(Deno.env.get("SUPABASE_URL")!, Deno.env.get("SUPABASE_SERVICE_ROLE_KEY")!);
    const raw = await req.text();

    // Mark a booking paid and confirmed (used by both verify and webhook)
    const markPaid = async (orderId: string, payId: string) => {
      const { data: r } = await db.from("reservations").select("*").eq("razorpay_order_id", orderId).maybeSingle();
      if (!r) return null;
      if (r.status === "Pending") {
        await db.from("reservations").update({
          status: "Confirmed", payment_method: "Razorpay " + payId, razorpay_payment_id: payId,
          confirmed_by: "Online payment", confirmed_at: new Date().toISOString(),
        }).eq("id", r.id);
        const { data: o } = await db.from("outlets").select("name,email").eq("id", r.outlet_id).maybeSingle();
        const d = `Booking ID: ${r.booking_code}\nOutlet: Watson’s ${o?.name}\nDate and time: ${r.date} at ${r.slot}\nGuests: ${r.pax}\nOccasion: ${r.occasion}\nGuest: ${r.name}\nMobile: ${r.phone}\nBooking amount paid: ₹${r.amount} (redeemable on food and beverages)`;
        await db.from("email_log").insert([
          { booking_code: r.booking_code, outlet_id: r.outlet_id, to_email: r.email, kind: "Guest",
            subject: `Booking ${r.booking_code} confirmed at Watson’s ${o?.name}`,
            body: `Hi ${r.name},\n\nYour payment is received and your table is confirmed.\n\n${d}\n\nWatson’s The Neighbourhood Bar` },
          { booking_code: r.booking_code, outlet_id: r.outlet_id, to_email: o?.email, kind: "Outlet",
            subject: `New paid booking ${r.booking_code}: ${r.name}, ${r.pax} guests`, body: d },
          ...(CC[r.outlet_id] || []).map((e) => ({ booking_code: r.booking_code, outlet_id: r.outlet_id, to_email: e,
            kind: "Outlet (CC)", subject: `New paid booking ${r.booking_code}: ${r.name}, ${r.pax} guests`,
            body: "Copy of the outlet booking email.\n\n" + d })),
        ]);
      }
      return r;
    };

    // 1. Razorpay webhook (backup if the guest closes the page after paying)
    const sig = req.headers.get("x-razorpay-signature");
    if (sig) {
      if (!WH_SECRET || !same(await hmac(WH_SECRET, raw), sig)) return json({ error: "bad signature" }, 400);
      const ev = JSON.parse(raw);
      const p = ev?.payload?.payment?.entity;
      if (ev.event === "payment.captured" && p?.order_id) await markPaid(p.order_id, p.id);
      return json({ ok: true });
    }

    const b = JSON.parse(raw || "{}");

    // 2. Create order: save the booking as Pending and open a Razorpay order
    if (b.action === "order") {
      const row = b.row || {};
      const pax = Number(row.pax);
      if (!(pax >= 1 && pax <= MAXPAX)) return json({ error: "Guests must be between 1 and 8." }, 400);
      if (!row.booking_code || !row.outlet_id || !row.name || !row.phone || !row.date || !row.slot)
        return json({ error: "Missing booking details." }, 400);
      const amount = pax * FEE;
      const res = await fetch("https://api.razorpay.com/v1/orders", {
        method: "POST",
        headers: { "Content-Type": "application/json", Authorization: "Basic " + btoa(KEY_ID + ":" + KEY_SECRET) },
        body: JSON.stringify({ amount: amount * 100, currency: "INR", receipt: row.booking_code }),
      });
      const order = await res.json();
      if (!res.ok) return json({ error: order?.error?.description || "Could not start payment." }, 502);
      const { error } = await db.from("reservations").insert({
        ...row, amount, status: "Pending", payment_method: "Razorpay (awaiting payment)",
        razorpay_order_id: order.id,
      });
      if (error) return json({ error: error.message }, 400);
      return json({ key: KEY_ID, order_id: order.id, amount: amount * 100 });
    }

    // 3. Verify the payment signature after the guest pays
    if (b.action === "verify") {
      const ok = same(await hmac(KEY_SECRET, b.order_id + "|" + b.payment_id), b.signature || "");
      if (!ok) return json({ error: "Payment could not be verified." }, 400);
      const r = await markPaid(b.order_id, b.payment_id);
      if (!r) return json({ error: "Booking not found." }, 404);
      return json({ ok: true });
    }
    return json({ error: "Unknown action." }, 400);
  } catch (e) {
    return json({ error: String((e as Error).message || e) }, 500);
  }
});
