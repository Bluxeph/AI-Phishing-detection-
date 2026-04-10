"""
=============================================================================
SYNTHETIC AI PHISHING EMAIL GENERATOR
=============================================================================
Generates a CSV with columns: text, label
- text  : email subject + " " + email body (one line per record)
- label : always 2 (AI-generated phishing)

HOW VARIETY IS ACHIEVED (see bottom of file for full explanation):
  1. Large, categorised subject/body pools covering 10 phishing types
  2. Dynamic placeholder substitution (names, banks, amounts, companies)
  3. Random tone modifiers injected per email
  4. Subject and body drawn from DIFFERENT category pools (cross-mixing)
     to avoid repetitive subject+body pairings
  5. Random insertion of urgency prefixes and sign-off lines
  6. Combinatorial shuffle with deduplication
=============================================================================
"""

import pandas as pd
import random
import re
import itertools

random.seed()   # truly random each run — no fixed seed

# ─────────────────────────────────────────────────────────────────────────────
# PLACEHOLDER POOLS
# These are substituted into templates at generation time so each email
# contains different names, figures, and brands — making records unique
# even when drawn from the same template.
# ─────────────────────────────────────────────────────────────────────────────

FIRST_NAMES = [
    "James", "Emma", "Oliver", "Sophia", "Liam", "Isabella", "Noah", "Mia",
    "William", "Charlotte", "Ethan", "Amelia", "Lucas", "Harper", "Mason",
    "Evelyn", "Logan", "Abigail", "Elijah", "Emily", "Aiden", "Elizabeth",
    "Jackson", "Scarlett", "Sebastian", "Victoria", "Carter", "Grace",
    "Michael", "Chloe", "Daniel", "Penelope", "Henry", "Riley", "Alexander",
    "Zoey", "Matthew", "Nora", "Joseph", "Lily", "David", "Eleanor",
    "Samuel", "Hannah", "Owen", "Lillian", "Wyatt", "Addison", "John",
    "Aubrey", "Jack", "Ellie", "Luke", "Stella", "Ryan", "Natalie", "Jordan",
    "Casey", "Morgan", "Taylor", "Alex", "Jamie", "Sam", "Robin", "Drew",
]

BANKS = [
    "Barclays", "HSBC", "NatWest", "Lloyds", "Halifax", "Santander",
    "TSB", "Monzo", "Starling Bank", "Metro Bank", "Chase", "Bank of America",
    "Wells Fargo", "Citibank", "TD Bank", "Royal Bank of Canada",
    "Commonwealth Bank", "ANZ", "Westpac", "Deutsche Bank",
]

COMPANIES = [
    "Amazon", "PayPal", "Netflix", "Spotify", "Apple", "Microsoft", "Google",
    "eBay", "Uber", "Deliveroo", "DHL", "Royal Mail", "FedEx", "UPS",
    "HMRC", "the IRS", "LinkedIn", "Facebook", "Instagram", "WhatsApp",
    "Dropbox", "Adobe", "Norton", "McAfee", "Currys", "Argos", "ASOS",
]

AMOUNTS = [
    "£150", "£299", "£450", "£89.99", "£1,200", "£34.50", "$199",
    "$450", "$1,500", "$89", "€250", "€99.99", "€350", "£750", "$2,000",
    "£49.99", "$75", "£500", "$120", "€180",
]

REFERENCE_CODES = [
    "TXN-882941", "REF-20948X", "INV-00321", "CASE-771829", "ID-449201",
    "ORD-992341", "SEC-003892", "AUTH-12834", "CLM-778821", "TICK-003421",
]

DEADLINES = [
    "24 hours", "12 hours", "48 hours", "2 hours", "6 hours",
    "the next 24 hours", "the next hour", "3 hours", "72 hours", "30 minutes",
]

URLS = [
    "https://secure-verify.account-portal.com/login",
    "https://bit.ly/3xR9pQz",
    "http://account-recovery-secure.com/verify",
    "https://paypal-security-alert.com/confirm",
    "http://banking-secure-portal.net/update",
    "https://tinyurl.com/securelogin99",
    "http://hmrc-refund-portal.co.uk/claim",
    "https://amazon-verify.account-update.com",
    "http://secure-login.netflix-billing.com",
    "https://irs-tax-refund.gov-portal.com/claim",
    "http://apple-id-locked.com/restore",
    "https://linkedln-verify.com/account",
    "http://dhl-parcel-pending.com/confirm",
    "https://fedex-delivery-failed.com/reschedule",
    "http://royal-mail-redelivery.co.uk/pay",
]

URGENCY_PREFIXES = [
    "URGENT: ", "ACTION REQUIRED: ", "IMPORTANT: ", "FINAL NOTICE: ",
    "SECURITY ALERT: ", "IMMEDIATE ACTION NEEDED: ", "WARNING: ",
    "CRITICAL ALERT: ", "NOTICE: ", "",  # empty = no prefix, adds variety
    "", "", "",  # weighted toward no prefix so not every subject is shouting
]

SIGN_OFFS = [
    "Click here to resolve this immediately: {url}",
    "Verify your account now to avoid suspension: {url}",
    "Act now before your access is permanently revoked: {url}",
    "Use the secure link below to confirm your details: {url}",
    "Follow this link immediately to restore your account: {url}",
    "To claim your reward, visit: {url}",
    "Complete your verification here: {url}",
    "Secure your account now: {url}",
    "Do not ignore this notice. Respond here: {url}",
    "You must take action now: {url}",
]

CLOSINGS = [
    "Regards, The Security Team",
    "Best wishes, Customer Support",
    "Sincerely, Account Services",
    "Kind regards, Billing Department",
    "Yours faithfully, Fraud Prevention Team",
    "Thank you, The Verification Team",
    "Best, IT Security",
    "Warm regards, Compliance Department",
    "Respectfully, Account Management",
    "The {company} Support Team",
]

TONE_INSERTS = [
    "This is your final warning.",
    "Failure to act will result in permanent account closure.",
    "We take the security of your account very seriously.",
    "This is an automated security notice.",
    "Do not share this message with anyone.",
    "Your personal data may be at risk.",
    "We have attempted to contact you multiple times.",
    "This matter requires your immediate personal attention.",
    "Your account has been flagged for suspicious behaviour.",
    "Legal proceedings may follow if this is not resolved.",
    "We are unable to process your request until this is resolved.",
    "Please treat this message as strictly confidential.",
    "",  # empty — not every email needs an extra tone insert
    "",
    "",
]


# ─────────────────────────────────────────────────────────────────────────────
# TEMPLATE POOLS — 10 phishing categories
# Each template uses {placeholder} syntax for dynamic substitution
# ─────────────────────────────────────────────────────────────────────────────

SUBJECT_TEMPLATES = [
    # Account suspension / security
    "{prefix}Your {company} account has been suspended",
    "{prefix}Unusual login detected on your {company} account",
    "{prefix}Your {company} password will expire in {deadline}",
    "{prefix}We have locked your {company} account for your safety",
    "{prefix}Security breach detected — verify your identity now",
    "{prefix}Your {company} account requires immediate verification",
    "{prefix}Login attempt from an unknown device on your account",
    "{prefix}Your {company} account will be deactivated in {deadline}",
    "{prefix}Confirm your identity to restore {company} access",
    "{prefix}Your session has been terminated by {company} security",

    # Financial / billing
    "{prefix}Your payment of {amount} to {company} has failed",
    "{prefix}Outstanding balance of {amount} — update billing now",
    "{prefix}Invoice {ref} from {company} requires your attention",
    "{prefix}Failed transaction: {amount} could not be processed",
    "{prefix}Your {company} subscription has been cancelled",
    "{prefix}Billing issue detected — your service will be suspended",
    "{prefix}Payment confirmation required for {amount}",
    "{prefix}Your {bank} account shows an unauthorised charge of {amount}",
    "{prefix}Direct debit of {amount} failed — action required",
    "{prefix}Your {company} order has been placed on hold",

    # Prize / reward
    "{prefix}Congratulations {name}, you have been selected!",
    "{prefix}You are the lucky winner of {amount}",
    "{prefix}Claim your exclusive {company} reward before it expires",
    "{prefix}Your prize of {amount} is waiting to be collected",
    "{prefix}Special offer selected just for you, {name}",
    "{prefix}You have qualified for a {amount} cashback reward",
    "{prefix}Limited time: Claim your free {company} gift card",
    "{prefix}Your loyalty reward of {amount} is ready to collect",

    # Delivery / parcel
    "{prefix}Your {company} delivery could not be completed",
    "{prefix}Parcel {ref} is awaiting your confirmation",
    "{prefix}Reschedule your {company} delivery — action needed",
    "{prefix}Your package has been held at the depot",
    "{prefix}Delivery failed: A small fee of {amount} is required",
    "{prefix}Track your {company} parcel — update required",

    # Tax / government
    "{prefix}HMRC: You are owed a tax refund of {amount}",
    "{prefix}IRS notice: Unpaid balance of {amount} on your account",
    "{prefix}Government benefit payment of {amount} pending",
    "{prefix}Tax return update required — respond within {deadline}",
    "{prefix}HMRC compliance review — your account has been flagged",

    # Credential harvesting
    "{prefix}Verify your {company} email address now",
    "{prefix}Your {company} password needs to be reset",
    "{prefix}Two-factor authentication issue on your account",
    "{prefix}Re-authenticate your {company} account",
    "{prefix}Your login credentials need to be confirmed",

    # Investment / greed
    "{prefix}Exclusive investment opportunity — {amount} guaranteed return",
    "{prefix}Your crypto wallet shows a pending transfer of {amount}",
    "{prefix}You have been pre-approved for a loan of {amount}",
    "{prefix}Unclaimed funds of {amount} registered in your name",
    "{prefix}Double your savings — limited time offer inside",
]

BODY_TEMPLATES = [
    # Account security bodies
    "Dear {name},<NEWLINE><NEWLINE>We have detected suspicious activity on your {company} account from an unrecognised device. To protect your account, we have temporarily restricted access.<NEWLINE><NEWLINE>You must verify your identity within {deadline} to restore full access. {tone}<NEWLINE><NEWLINE>{cta}<NEWLINE><NEWLINE>{closing}",

    "Dear {name},<NEWLINE><NEWLINE>Your {company} account has been flagged following a failed login attempt from an IP address in an unusual location. As a precaution, your account has been suspended pending verification.<NEWLINE><NEWLINE>Verify now within {deadline} to avoid permanent closure. {tone}<NEWLINE><NEWLINE>{cta}<NEWLINE><NEWLINE>{closing}",

    "Hello {name},<NEWLINE><NEWLINE>A new device has attempted to access your {company} account. If this was not you, your account may be compromised. We require you to confirm your identity immediately.<NEWLINE><NEWLINE>{tone}<NEWLINE><NEWLINE>{cta}<NEWLINE><NEWLINE>{closing}",

    "Hi {name},<NEWLINE><NEWLINE>Your {company} password is scheduled to expire within {deadline}. To prevent being locked out of your account, please reset your password using the link below.<NEWLINE><NEWLINE>{tone}<NEWLINE><NEWLINE>{cta}<NEWLINE><NEWLINE>{closing}",

    "To {name},<NEWLINE><NEWLINE>Our security systems have identified that your {company} account credentials may have been exposed in a recent data breach. Immediate action is required to secure your account.<NEWLINE><NEWLINE>{tone}<NEWLINE><NEWLINE>{cta}<NEWLINE><NEWLINE>{closing}",

    # Financial bodies
    "Dear {name},<NEWLINE><NEWLINE>We were unable to process a payment of {amount} associated with your {company} account. Your account will be suspended within {deadline} if this is not resolved.<NEWLINE><NEWLINE>Please update your billing information immediately. {tone}<NEWLINE><NEWLINE>{cta}<NEWLINE><NEWLINE>{closing}",

    "Hello {name},<NEWLINE><NEWLINE>Your {bank} account has been flagged for an unauthorised transaction of {amount} (reference: {ref}). If you did not authorise this payment, you must act immediately.<NEWLINE><NEWLINE>{tone}<NEWLINE><NEWLINE>{cta}<NEWLINE><NEWLINE>{closing}",

    "Dear {name},<NEWLINE><NEWLINE>Invoice {ref} for {amount} from {company} is now overdue. Failure to settle this balance within {deadline} will result in your account being referred to our collections team.<NEWLINE><NEWLINE>{tone}<NEWLINE><NEWLINE>{cta}<NEWLINE><NEWLINE>{closing}",

    "Hi {name},<NEWLINE><NEWLINE>We have been unable to collect your direct debit payment of {amount}. Your {company} subscription is at risk of cancellation.<NEWLINE><NEWLINE>Update your payment details now to avoid interruption. {tone}<NEWLINE><NEWLINE>{cta}<NEWLINE><NEWLINE>{closing}",

    "Dear Customer,<NEWLINE><NEWLINE>A charge of {amount} has been applied to your {bank} account under reference {ref}. If you do not recognise this transaction, please verify your account immediately.<NEWLINE><NEWLINE>{tone}<NEWLINE><NEWLINE>{cta}<NEWLINE><NEWLINE>{closing}",

    # Prize / reward bodies
    "Dear {name},<NEWLINE><NEWLINE>Congratulations! You have been selected from our database as the recipient of a {amount} reward. This is a limited-time offer and must be claimed within {deadline}.<NEWLINE><NEWLINE>{tone}<NEWLINE><NEWLINE>{cta}<NEWLINE><NEWLINE>{closing}",

    "Hello {name},<NEWLINE><NEWLINE>Your {company} loyalty account has accumulated enough points for a {amount} cashback reward. This reward expires in {deadline} — claim it now before it is forfeited.<NEWLINE><NEWLINE>{tone}<NEWLINE><NEWLINE>{cta}<NEWLINE><NEWLINE>{closing}",

    "Dear {name},<NEWLINE><NEWLINE>Our records show that you are eligible for an unclaimed benefit of {amount}. This has been held pending your confirmation. To release your funds, we need to verify your identity.<NEWLINE><NEWLINE>{tone}<NEWLINE><NEWLINE>{cta}<NEWLINE><NEWLINE>{closing}",

    "Hi {name},<NEWLINE><NEWLINE>You have been randomly selected to receive a complimentary {company} gift card worth {amount}. To activate your reward, please verify your account details using the link below.<NEWLINE><NEWLINE>{tone}<NEWLINE><NEWLINE>{cta}<NEWLINE><NEWLINE>{closing}",

    # Delivery bodies
    "Dear {name},<NEWLINE><NEWLINE>We attempted to deliver your {company} parcel (ref: {ref}) but were unable to complete delivery. A redelivery fee of {amount} is required to reschedule your delivery.<NEWLINE><NEWLINE>{tone}<NEWLINE><NEWLINE>{cta}<NEWLINE><NEWLINE>{closing}",

    "Hello,<NEWLINE><NEWLINE>Your parcel from {company} is currently held at our depot (ref: {ref}). To arrange redelivery, please confirm your address and pay the outstanding customs fee of {amount}.<NEWLINE><NEWLINE>{tone}<NEWLINE><NEWLINE>{cta}<NEWLINE><NEWLINE>{closing}",

    "Dear {name},<NEWLINE><NEWLINE>Your {company} package was returned to our facility as delivery was unsuccessful. Please update your delivery details within {deadline} to avoid your parcel being destroyed.<NEWLINE><NEWLINE>{tone}<NEWLINE><NEWLINE>{cta}<NEWLINE><NEWLINE>{closing}",

    # Tax / government bodies
    "Dear {name},<NEWLINE><NEWLINE>HMRC has calculated that you are owed a tax refund of {amount} for the previous financial year. To receive your refund, you must submit your bank details for verification.<NEWLINE><NEWLINE>{tone}<NEWLINE><NEWLINE>{cta}<NEWLINE><NEWLINE>{closing}",

    "Dear Taxpayer,<NEWLINE><NEWLINE>Our records indicate an outstanding balance of {amount} on your tax account (ref: {ref}). If this is not resolved within {deadline}, legal proceedings may be initiated against you.<NEWLINE><NEWLINE>{tone}<NEWLINE><NEWLINE>{cta}<NEWLINE><NEWLINE>{closing}",

    "Hello {name},<NEWLINE><NEWLINE>You have an unclaimed government benefit payment of {amount} registered to your National Insurance number. To claim this payment, please verify your identity using the link below.<NEWLINE><NEWLINE>{tone}<NEWLINE><NEWLINE>{cta}<NEWLINE><NEWLINE>{closing}",

    # Investment bodies
    "Dear {name},<NEWLINE><NEWLINE>You have been pre-approved for an exclusive investment opportunity with a guaranteed return of {amount}. This offer is only available for the next {deadline} and is strictly limited.<NEWLINE><NEWLINE>{tone}<NEWLINE><NEWLINE>{cta}<NEWLINE><NEWLINE>{closing}",

    "Hi {name},<NEWLINE><NEWLINE>Your crypto account is showing a pending withdrawal of {amount} that has not been completed. Verify your wallet credentials immediately to release these funds to your account.<NEWLINE><NEWLINE>{tone}<NEWLINE><NEWLINE>{cta}<NEWLINE><NEWLINE>{closing}",

    "Dear {name},<NEWLINE><NEWLINE>Our financial team has identified unclaimed funds of {amount} linked to your account. These funds will be returned to the government if not claimed within {deadline}.<NEWLINE><NEWLINE>{tone}<NEWLINE><NEWLINE>{cta}<NEWLINE><NEWLINE>{closing}",

    # Credential harvesting bodies
    "Dear {name},<NEWLINE><NEWLINE>As part of our routine security upgrade, all {company} users are required to re-verify their account credentials. Your account will be suspended if this is not completed within {deadline}.<NEWLINE><NEWLINE>{tone}<NEWLINE><NEWLINE>{cta}<NEWLINE><NEWLINE>{closing}",

    "Hello {name},<NEWLINE><NEWLINE>We have sent you this message because your {company} two-factor authentication device is no longer recognised. Please re-authenticate your account to maintain access.<NEWLINE><NEWLINE>{tone}<NEWLINE><NEWLINE>{cta}<NEWLINE><NEWLINE>{closing}",

    "Dear {name},<NEWLINE><NEWLINE>Your {company} email address needs to be verified following a recent update to our systems. Unverified accounts will be deactivated after {deadline}.<NEWLINE><NEWLINE>{tone}<NEWLINE><NEWLINE>{cta}<NEWLINE><NEWLINE>{closing}",
]


# ─────────────────────────────────────────────────────────────────────────────
# SUBSTITUTION ENGINE
# ─────────────────────────────────────────────────────────────────────────────

def fill_template(template: str) -> str:
    """
    Replaces all {placeholder} tokens in a template with random values.
    Every call draws fresh random values — so the same template produces
    a different email each time it is used.
    """
    url     = random.choice(URLS)
    cta     = random.choice(SIGN_OFFS).replace("{url}", url)
    closing = random.choice(CLOSINGS).replace("{company}", random.choice(COMPANIES))
    tone    = random.choice(TONE_INSERTS)

    result = template.format(
        name     = random.choice(FIRST_NAMES),
        company  = random.choice(COMPANIES),
        bank     = random.choice(BANKS),
        amount   = random.choice(AMOUNTS),
        ref      = random.choice(REFERENCE_CODES),
        deadline = random.choice(DEADLINES),
        prefix   = random.choice(URGENCY_PREFIXES),
        cta      = cta,
        closing  = closing,
        tone     = tone,
    )

    # Collapse any double spaces left by empty tone inserts
    result = re.sub(r"  +", " ", result)
    result = re.sub(r"<NEWLINE><NEWLINE><NEWLINE>+", "<NEWLINE><NEWLINE>", result)

    return result.strip()


def generate_record() -> dict:
    """
    Generates one email record.

    KEY VARIETY MECHANISM — cross-category mixing:
    Subject and body are drawn INDEPENDENTLY from their template pools.
    This means a financial-themed subject can pair with a credential-harvesting
    body, creating a much larger effective combination space and preventing
    the repetitive subject+body pairings of the original code.
    """
    subject = fill_template(random.choice(SUBJECT_TEMPLATES))
    body    = fill_template(random.choice(BODY_TEMPLATES))
    text    = subject + " " + body
    return {"text": text, "label": 2}


# ─────────────────────────────────────────────────────────────────────────────
# GENERATION
# ─────────────────────────────────────────────────────────────────────────────

def generate(num_samples: int = 3000, output_path: str = "ai_phishing_synthetic.csv"):
    print(f"Generating {num_samples} synthetic AI phishing emails...")

    records = []
    seen    = set()
    attempts = 0
    max_attempts = num_samples * 10

    while len(records) < num_samples and attempts < max_attempts:
        attempts += 1
        record = generate_record()
        # Deduplicate on first 80 chars of text
        key = record["text"][:80]
        if key not in seen:
            seen.add(key)
            records.append(record)

    df = pd.DataFrame(records, columns=["text", "label"])
    df.to_csv(output_path, index=False, quoting=1)  # QUOTE_ALL

    print(f"Done.")
    print(f"  Records generated:  {len(records)}")
    print(f"  Unique records:     {len(seen)}")
    print(f"  Label:              2 (AI-generated phishing)")
    print(f"  Output:             {output_path}")
    print(f"\nPreview:")
    print(f"  {records[0]['text'][:200]}...")


if __name__ == "__main__":
    generate(num_samples=150)


"""
=============================================================================
HOW THIS GENERATES MORE VARIED AND DIFFERENT RECORDS
=============================================================================

ORIGINAL APPROACH (problem):
  The original code used itertools.product() on 3 fixed lists of 15 items each.
  This created at most 15x15x15 = 3,375 combinations, but every combination
  was predictable and the subject/sender/body always came from the SAME row
  index. Records were formulaic and repetitive.

NEW APPROACH (improvements):

1. LARGE CATEGORISED TEMPLATE POOLS
   50 subject templates and 26 body templates across 10 phishing categories
   (account security, financial, prize/reward, delivery, tax/government,
   credential harvesting, investment). More raw material = more variety.

2. DYNAMIC PLACEHOLDER SUBSTITUTION
   Templates contain {name}, {company}, {bank}, {amount}, {ref}, {deadline},
   {url} placeholders. Every time a template is used, fresh random values are
   drawn from pools of 60+ names, 20 banks, 27 companies, 20 amounts, etc.
   The same template can produce hundreds of distinct emails.

3. CROSS-CATEGORY MIXING
   Subject and body are selected INDEPENDENTLY. A delivery-themed subject
   can pair with a financial-threat body. This multiplies the effective
   combination space to 50 x 26 x (placeholder combinations) = millions
   of distinct possible emails.

4. RANDOM TONE INSERTS
   15 different tone-setting sentences (plus empty) are injected into the
   body at a designated {tone} position. This varies the emotional pressure
   and phrasing of each email without duplicating templates.

5. RANDOM SIGN-OFFS AND CLOSINGS
   10 different call-to-action phrases and 10 different closing lines,
   each also substituting company names, so the ending of every email varies.

6. URGENCY PREFIX VARIATION
   Subject lines randomly receive urgency prefixes (URGENT:, WARNING:, etc.)
   or no prefix at all, weighted toward no prefix so not every subject line
   is in capitals.

7. DEDUPLICATION
   A seen-set tracks the first 80 characters of each generated email.
   Near-duplicate records are discarded and regenerated.
=============================================================================
"""
