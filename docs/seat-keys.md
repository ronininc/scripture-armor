# Commercial access — membership (Ronin Inc)

**This document replaces the retired seat-key scheme.** An earlier design
sold "seat keys": a per-seat price for companies, payment in crypto
via K-Pay, and free individual access through a Ronin Inc Discord library.
**That scheme is not the shipped system and none of it is live. There is
no seat price, no crypto payment route, and no free Discord tier.** What
ships is membership:

- **Apply and get screened.** Access starts with the application at
  <https://ronininc.org/scripture-armor>. Ronin Inc screens every
  applicant; the Discord denylist overrides payment.
- **30 days free, then $99/month.** An approved membership opens with
  30 days free; the first $99 falls due on day 31. One free term per
  member.
- **Enterprise is negotiated per person.** There is no public enterprise
  price. A custom price — discount, increase, or waived — is attached to
  the member's account when Ronin Inc generates their login in the CRM,
  and invoices generate from that membership cost.
- **Payment is Ronin Pay** at checkout: Cash App, X Money, or PayPal.
- **Activation.** The download is public; the member signs into the app
  with their issued login and the CRM validates the membership
  entitlement. A member account exists for exactly two purposes: link
  the customer to their machine for activation, and customer service.
- **Lapse.** When a membership lapses, improvements and extension lock.
  What is already protected keeps running, permanently and offline.
  Members own what they run; they do not rent it.

## Historical note

The seat-key design (Ed25519-signed seat keys, a `seat-registry.json`
hash allowlist, Discord-library admission for individuals, K-Pay
payment) is recorded in this repo's history. It issues nothing, no
price in it is real, and it is not a way to buy or unlock Scripture
Armor. It is named here so the record shows it was replaced, not lost.
