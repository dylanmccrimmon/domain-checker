<script setup>
import { ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'

const route = useRoute()
const router = useRouter()

const domain = ref('')
const loading = ref(false)
const sections = ref([])

function runFromInput() {
  if (!domain.value) return
  router.push(`/${domain.value}`)
}

watch(
  () => route.params.domain,
  async (newDomain) => {
    if (!newDomain) return

    domain.value = newDomain
    await runCheck()
  },
  { immediate: true }
)

async function doh(name, type) {
  const res = await fetch(
    `https://cloudflare-dns.com/dns-query?name=${name}&type=${type}`,
    {
      headers: {
        accept: 'application/dns-json',
      },
    }
  )

  return res.json()
}

async function checkDomainExists(domain) {
  try {
    const res = await doh(domain, 'A')

    // NXDOMAIN = domain does not exist
    if (res.Status === 3) {
      return false
    }

    // other failure states
    if (res.Status !== 0 && res.Status !== 2) {
      return false
    }

    return true
  } catch (e) {
    return false
  }
}

function parseTXT(data) {
  if (!data.Answer) return []

  return data.Answer
    .filter(r => r.type === 16)
    .map(r => r.data.replace(/\"/g, ''))
}

function createTest(
  title,
  description,
  value,
  status
) {
  return {
    title,
    description,
    value,
    status,
  }
}

//
// SPF
//

async function analyseSPF(domain) {
  const txtData = await doh(domain, 'TXT')
  const txtRecords = parseTXT(txtData)

  const spfRecords = txtRecords.filter(t =>
    t.startsWith('v=spf1')
  )

  const spf = spfRecords[0] || null

  const includes = spf
    ? [...spf.matchAll(/include:([^\s]+)/g)]
    : []

  const allMatch = spf
    ? spf.match(/\s(~|\-|\+|\?)all/)
    : null

  const validSyntax = spf
    ? /^v=spf1\s.+/.test(spf)
    : false

  const includeChecks = []

  for (const include of includes) {
    const includeDomain = include[1]

    try {
      const lookup = await doh(
        includeDomain,
        'TXT'
      )

      includeChecks.push({
        domain: includeDomain,
        valid: !!lookup.Answer?.length,
      })
    } catch {
      includeChecks.push({
        domain: includeDomain,
        valid: false,
      })
    }
  }

  const includeIssues = includeChecks.filter(
    i => !i.valid
  )

  return {
    spf,
    spfCount: spfRecords.length,
    includeCount: includes.length,
    all: allMatch ? allMatch[1] : null,
    validSyntax,
    includeChecks,
    includeIssues,
  }
}

//
// DMARC
//

async function analyseDMARC(domain) {
  const d = await doh(`_dmarc.${domain}`, 'TXT')

  const rec = parseTXT(d).find(t =>
    t.includes('v=DMARC1')
  )

  const policy = rec?.match(
    /p=(none|quarantine|reject)/
  )

  return {
    record: rec,
    policy: policy ? policy[1] : null,
  }
}

//
// DKIM
//

async function checkDKIMSelector(
  domain,
  selector
) {
  const d = await doh(
    `${selector}._domainkey.${domain}`,
    'TXT'
  )

  const records = parseTXT(d)

  return {
    selector,
    found: records.length > 0,
    record:
      records[0] ||
      'No DKIM record found',
  }
}

async function analyseDKIM(domain) {
  const selectors = [
    'default',
    'selector1',
    'selector2',
    'google',
    'k1',
    'dkim',
  ]

  const results = []

  for (const selector of selectors) {
    results.push(
      await checkDKIMSelector(
        domain,
        selector
      )
    )
  }

  return results
}

//
// DNSSEC
//

async function analyseDNSSEC(domain) {
  const ds = await doh(domain, 'DS')
  const dnskey = await doh(domain, 'DNSKEY')
  const a = await doh(domain, 'A')

  return {
    hasDS: !!ds.Answer?.length,
    hasDNSKEY: !!dnskey.Answer?.length,
    validated: a.AD === true,
  }
}

//
// Known stale records
//

async function analyseStale(domain) {
  async function cname(name) {
    const d = await doh(name, 'CNAME')
    return d.Answer || []
  }

  async function srv(name) {
    const d = await doh(name, 'SRV')
    return d.Answer || []
  }

  return {
    sipTls: await srv(
      `_sip._tls.${domain}`
    ),

    sip: await cname(
      `sip.${domain}`
    ),

    lyncdiscover: await cname(
      `lyncdiscover.${domain}`
    ),

    federation: await srv(
      `_sipfederationtls._tcp.${domain}`
    ),

    msoid: await cname(
      `msoid.${domain}`
    ),
  }
}

//
// Run checks
//

async function runCheck() {
  if (!domain.value) return
  router.push(`/${domain.value}`)

  loading.value = true
  sections.value = []


  const exists = await checkDomainExists(domain.value)

  if (!exists) {
    sections.value.push({
      title: 'Domain not found',
      summary: 'This domain does not appear to exist',
      status: 'bad',
      tests: [
        createTest(
          'DNS resolution',
          'Checks NS records',
          'No NS records found for this domain',
          'bad'
        ),
      ],
    })

    loading.value = false
    return
  }

  try {
    //
    // SPF
    //

    const spf = await analyseSPF(
      domain.value
    )

    sections.value.push({
      title: 'SPF',

      summary:
        'SPF configuration checks completed',

      info: [
        {
          title: 'What is SPF?',
          text:
            'Sender Policy Framework (SPF) is an email-authentication technique used to prevent attackers from sending email on behalf of your domain. SPF allows you to publish authorised mail servers and works alongside DKIM and DMARC.',
        },
      ],

      status: spf.spf
        ? 'good'
        : 'bad',

      tests: [
        createTest(
          'Resolved SPF record',
          'Displays the SPF TXT record returned by DNS',
          spf.spf ||
            'No SPF record detected',
          spf.spf
            ? 'good'
            : 'bad'
        ),

        createTest(
          'Is there a single SPF record?',
          'Checks whether exactly one SPF TXT record exists',
          `${spf.spfCount} SPF record(s) found`,
          spf.spfCount === 1
            ? 'good'
            : 'bad'
        ),

        createTest(
          'Are the tags and values used valid?',
          'Checks SPF syntax and formatting',
          spf.validSyntax
            ? 'Valid SPF syntax detected'
            : 'Invalid SPF syntax detected',
          spf.validSyntax
            ? 'good'
            : 'bad'
        ),

        createTest(
          'Is there a strong ending to the SPF record (ie -all or ~all)?',
          'Checks the SPF enforcement qualifier',
          spf.all
            ? `${spf.all}all`
            : 'No all qualifier found',
          spf.all === '-' ||
            spf.all === '~'
            ? 'good'
            : 'warn'
        ),

        createTest(
          'Are the referenced records free of syntax issues?',
          'Checks include: references resolve correctly',
          spf.includeIssues.length === 0
            ? 'All referenced include records resolved successfully'
            : spf.includeIssues
                .map(i => i.domain)
                .join(', '),
          spf.includeIssues.length === 0
            ? 'good'
            : 'warn'
        ),

        createTest(
          'Do all the lookups to other DNS records work?',
          'Checks referenced SPF include lookups',
          `${spf.includeChecks.filter(i => i.valid).length}/${spf.includeChecks.length} lookups succeeded`,
          spf.includeIssues.length === 0
            ? 'good'
            : 'warn'
        ),

        createTest(
          'Is the number of DNS lookups under the limit of 10?',
          'SPF permits a maximum of 10 DNS-based lookups',
          `${spf.includeCount} include lookups detected`,
          spf.includeCount < 10
            ? 'good'
            : 'warn'
        ),
      ],
    })

    //
    // DMARC
    //

    const dmarc =
      await analyseDMARC(
        domain.value
      )

    sections.value.push({
      title: 'DMARC',

      summary:
        'DMARC policy checks completed',

      info: [
        {
          title: 'What is DMARC?',
          text:
            "Anti-spoofing is about making it difficult for fake emails to be sent from your organisation's email address. DMARC is the key anti-spoofing control that organisations should implement, working alongside SPF and DKIM.\n\nDMARC allows domain owners to tell receiving mail servers how to handle email that fails authentication checks. It also provides reporting so organisations can understand how their email is being used and whether unauthorised systems are attempting to send email on their behalf.",
        },
      ],

      status: dmarc.record
        ? 'good'
        : 'bad',

      tests: [
        createTest(
          'Record exists',
          'Checks if a DMARC record exists',
          dmarc.record ||
            'No DMARC record detected',
          dmarc.record
            ? 'good'
            : 'bad'
        ),

        createTest(
          'Policy is enforced',
          'Checks for reject or quarantine policy',
          dmarc.policy ||
            'Unknown',
          dmarc.policy ===
            'reject' ||
            dmarc.policy ===
              'quarantine'
            ? 'good'
            : 'warn'
        ),
      ],
    })

    //
    // DKIM
    //

    const dkim =
      await analyseDKIM(
        domain.value
      )

    const foundDKIM =
      dkim.filter(
        selector =>
          selector.found
      )

    sections.value.push({
      title: 'DKIM',

      summary: foundDKIM.length
        ? 'DKIM selector checks completed'
        : 'No common DKIM selectors found',

      info: [
        {
          title: 'What is DKIM?',
          text:
            'DomainKeys Identified Mail (DKIM) is an email authentication standard that allows organisations to digitally sign outbound email messages. Receiving mail servers can validate the signature to confirm that the email genuinely came from your domain and was not modified during transit.\n\nDKIM works alongside SPF and DMARC as part of a layered anti-spoofing and email security strategy.',
        },
      ],

      status: foundDKIM.length
        ? 'good'
        : 'warn',

      tests: foundDKIM.length
        ? foundDKIM.map(
            selector =>
              createTest(
                selector.selector,
                'Checks whether the DKIM selector exists',
                selector.record,
                'good'
              )
          )
        : [
            createTest(
              'DKIM selectors',
              'Checks common DKIM selectors',
              'No common DKIM selectors detected',
              'warn'
            ),
          ],
    })

    //
    // DNSSEC
    //

    const dnssec =
      await analyseDNSSEC(
        domain.value
      )

    sections.value.push({
      title: 'DNSSEC',

      summary:
        'DNSSEC validation checks completed',

      info: [
        {
          title: 'What is DNSSEC?',
          text:
            'Domain Name System Security Extensions (DNSSEC) is a security feature that protects DNS responses from tampering and spoofing. DNSSEC uses cryptographic signatures to verify that DNS records returned to clients are authentic and have not been altered in transit.\n\nWithout DNSSEC, attackers may be able to manipulate DNS responses and redirect users or services to malicious destinations.',
        },
      ],

      status: dnssec.validated
        ? 'good'
        : 'warn',

      tests: [
        createTest(
          'DS records present',
          'Checks whether DS records exist',
          dnssec.hasDS
            ? 'Present'
            : 'Not found',
          dnssec.hasDS
            ? 'good'
            : 'warn'
        ),

        createTest(
          'DNSKEY records present',
          'Checks whether DNSKEY records exist',
          dnssec.hasDNSKEY
            ? 'Present'
            : 'Not found',
          dnssec.hasDNSKEY
            ? 'good'
            : 'warn'
        ),

        createTest(
          'DNSSEC validated',
          'Checks AD validation flag',
          dnssec.validated
            ? 'Validated'
            : 'Not validated',
          dnssec.validated
            ? 'good'
            : 'warn'
        ),
      ],
    })

    //
    // Known stale records
    //

    const stale =
      await analyseStale(
        domain.value
      )

    const staleTests = [
      {
        key: '_sip._tls',
        desc:
          'Legacy SIP SRV record',
        value: stale.sipTls,
      },

      {
        key: 'sip',
        desc:
          'Legacy SIP CNAME record',
        value: stale.sip,
      },

      {
        key: 'lyncdiscover',
        desc:
          'Legacy discovery record',
        value:
          stale.lyncdiscover,
      },

      {
        key:
          '_sipfederationtls._tcp',
        desc:
          'Legacy federation SRV record',
        value:
          stale.federation,
      },

      {
        key: 'msoid',
        desc:
          'Legacy identity record',
        value: stale.msoid,
      },
    ]

    const staleFound =
      staleTests.some(
        t => t.value.length
      )

    sections.value.push({
      title:
        'Known Stale DNS Records',

      summary:
        'Legacy Microsoft 365 / Skype for Business records checked',

      info: [
        {
          title:
            'What are Known Stale DNS Records?',
          text:
            'Legacy Microsoft 365, Skype for Business and Lync DNS records are often left behind after migrations or service retirements. These stale records may expose unnecessary services, reveal historic infrastructure information, or create confusion during troubleshooting.\n\nReviewing and removing unused DNS records helps reduce attack surface, improves DNS hygiene, and ensures only actively used services remain publicly discoverable.',
        },
      ],

      status: staleFound
        ? 'warn'
        : 'good',

      tests: staleTests.map(
        test =>
          createTest(
            test.key,
            test.desc,

            test.value.length
              ? JSON.stringify(
                  test.value
                )
              : 'Not found',

            test.value.length
              ? 'warn'
              : 'good'
          )
      ),
    })
  } finally {
    loading.value = false
  }
}
</script>

<template>
  <div class="max-w-6xl mx-auto p-6">
    <div class="mb-8">
      <h1 class="text-4xl font-bold">
        Domain Checker
      </h1>

      <p
        class="text-slate-600 mt-2 text-lg"
      >
        SPF • DMARC • DKIM • DNSSEC
      </p>
    </div>

    <div class="flex gap-3 mb-8">
      <input
        v-model="domain"
        placeholder="example.com"
        class="flex-1 p-4 rounded-xl border border-slate-300 bg-white shadow-sm"
        @keyup.enter="runCheck"
      />

      <button
        @click="runCheck"
        class="px-6 py-4 rounded-xl bg-indigo-600 hover:bg-indigo-500 text-white font-semibold shadow-sm"
      >
        {{
          loading
            ? 'Checking...'
            : 'Run Check'
        }}
      </button>
    </div>

    <div class="space-y-6">
      <div
        v-for="section in sections"
        :key="section.title"
        class="bg-white rounded-xl shadow-sm border border-slate-200 overflow-hidden"
      >
        <div
          class="h-1"
          :class="{
            'bg-green-600':
              section.status ===
              'good',

            'bg-yellow-500':
              section.status ===
              'warn',

            'bg-red-500':
              section.status ===
              'bad',
          }"
        />

        <div
          class="p-6 border-b border-slate-200"
        >
          <div
            class="flex items-center gap-3 mb-3"
          >
            <div
              class="w-3 h-3 rounded-full"
              :class="{
                'bg-green-600':
                  section.status ===
                  'good',

                'bg-yellow-500':
                  section.status ===
                  'warn',

                'bg-red-500':
                  section.status ===
                  'bad',
              }"
            />

            <div
              class="text-xl font-bold"
            >
              {{ section.title }}
            </div>
          </div>

          <div
            class="text-2xl font-semibold text-slate-900"
          >
            {{ section.summary }}
          </div>

          <div
            v-if="
              section.info?.length
            "
            class="mt-4 space-y-2"
          >
            <details
              v-for="item in section.info"
              :key="item.title"
              class="bg-slate-50 border border-slate-200 rounded-lg"
            >
              <summary
                class="cursor-pointer px-4 py-3 font-medium text-sm text-slate-700 hover:bg-slate-100 rounded-lg"
              >
                {{ item.title }}
              </summary>

              <div
                class="px-4 pb-4 text-sm text-slate-600 leading-6 whitespace-pre-line"
              >
                {{ item.text }}
              </div>
            </details>
          </div>
        </div>

        <div
          class="p-6 bg-slate-50 space-y-3"
        >
          <div
            v-for="test in section.tests"
            :key="test.title"
            class="bg-white border border-slate-200 rounded-xl p-4"
          >
            <div
              class="grid grid-cols-12 gap-4 items-start"
            >
              <div
                class="col-span-5"
              >
                <div
                  class="font-semibold text-sm"
                >
                  {{ test.title }}
                </div>

                <div
                  class="text-xs text-slate-500 mt-1"
                >
                  {{
                    test.description
                  }}
                </div>
              </div>

              <div
                class="col-span-5"
              >
                <div
                  class="font-mono text-xs break-all bg-slate-50 border border-slate-200 rounded p-2"
                >
                  {{ test.value }}
                </div>
              </div>

              <div
                class="col-span-2 flex justify-end"
              >
                <div
                  class="px-2 py-1 rounded-full text-xs font-semibold"
                  :class="{
                    'bg-green-100 text-green-800':
                      test.status ===
                      'good',

                    'bg-yellow-100 text-yellow-800':
                      test.status ===
                      'warn',

                    'bg-red-100 text-red-800':
                      test.status ===
                      'bad',
                  }"
                >
                  {{
                    test.status.toUpperCase()
                  }}
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>
  </div>
</template>