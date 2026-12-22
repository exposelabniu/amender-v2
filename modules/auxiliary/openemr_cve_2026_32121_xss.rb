##
# This module requires Metasploit: https://metasploit.com/download
# Current source: https://github.com/rapid7/metasploit-framework
##

class MetasploitModule < Msf::Auxiliary
  include Msf::Exploit::Remote::HttpClient
  include Msf::Auxiliary::Report

  def initialize(info = {})
    super(
      update_info(
        info,
        'Name' => 'OpenEMR prior to 8.2.0 Signer Pad DOM-Based Stored XSS',
        'Description' => %q{
          DOM-based stored cross-site scripting (CWE-79) in the OpenEMR electronic-signature
          ("signer pad") feature prior to 8.2.0. When a layout field of type patient-signature
          or admin-signature is rendered in staff context, library/options.inc.php emits a
          clickable image (data-action=fetch_signature). Clicking it makes the signer client
          (portal/sign/assets/signer_api.js) POST to portal/sign/lib/show-signature.php with
          mode=fetch_info, which returns the signer's name as CONCAT(fname, lname) taken
          UNSANITISED from patient_data / users. The client then injects that name into the DOM
          via jQuery .html():

            $('#openSignModal #labelName').html("&nbsp;"+msgSignator+":&nbsp;<b>"+signerName+"</b>");

          Because .html() parses markup, a patient (or user) whose stored name contains HTML -
          e.g. <img src=x onerror=...> - executes script in the browser of any staff user who
          opens the signing modal: a stored XSS whose payload is controlled by a low-trust data
          field and whose victim is a higher-trust viewer. The 8.2.0 fix replaces the sink with
          safe DOM construction: $('#...labelName').empty()...append($("<b>").text(signerName)),
          where .text() HTML-escapes the value.

          Live DOM execution was confirmed out-of-band in a headless browser (the seeded benign
          marker payload fired via the signing modal on a vulnerable build and was inert on the
          patched build). This module performs the read-only, non-destructive half: it fetches
          the shipped signer_api.js and fingerprints whether the vulnerable unescaped .html()
          signerName sink is present (vulnerable) or whether the escaped .text(signerName)
          construction is present (patched). It writes nothing and never submits the name-leaking
          fetch_info request.
        },
        'Author' => ['AMENDER', 'Rezwanul Haque'],
        'License' => MSF_LICENSE,
        'References' => [['CVE', '2026-32121']],
        'DisclosureDate' => '2026-02-25',
        'Notes' => {
          'Stability' => [CRASH_SAFE],
          'Reliability' => [REPEATABLE_SESSION],
          'SideEffects' => []
        }
      )
    )

    register_options(
      [
        OptString.new('TARGETURI', [true, 'The base path to OpenEMR', '/']),
        OptString.new('JSPATH', [true, 'Path to the signer client script',
                                 'portal/sign/assets/signer_api.js'])
      ]
    )
  end

  def run
    parts = datastore['JSPATH'].split('/').reject(&:empty?)
    res = send_request_cgi('method' => 'GET',
                           'uri' => normalize_uri(datastore['TARGETURI'], *parts))
    unless res
      print_error('No response fetching the signer client script')
      return
    end
    if res.code != 200
      print_error("signer_api.js not served (HTTP #{res.code}) - OpenEMR not present at this path")
      return
    end

    body = res.body.to_s
    # vulnerable: the label sink uses jQuery .html() with the concatenated signerName
    vuln_sink = body.include?("labelName').html(") && body.include?('signerName')
    # patched: the sink was rewritten to escape via .text(signerName)
    safe_sink = body.include?("labelName').empty()") || body.include?('.text(signerName)')

    print_status("GET /#{parts.join('/')} -> HTTP #{res.code}, len=#{body.length}")
    print_status("unescaped .html(signerName) sink=#{vuln_sink}, escaped .text(signerName) sink=#{safe_sink}")

    if vuln_sink && !safe_sink
      print_good('CVE-2026-32121 confirmed - the shipped signer client injects the server-supplied ' \
                 "signerName via jQuery .html() with no encoding. A patient/user whose stored name " \
                 'contains markup (e.g. <img src=x onerror=...>) executes script in the signing ' \
                 'staff member\'s browser (DOM-based stored XSS). The 8.2.0 fix escapes it via .text().')
      report_vuln(host: rhost, port: rport, name: name, refs: references,
                  info: 'signer_api.js injects unescaped signerName via jQuery .html() (DOM stored XSS)')
    elsif safe_sink
      print_error('Not vulnerable - the signer client escapes signerName via .text() (build patched >= 8.2.0)')
    else
      print_error('Not confirmed - expected signer sink not found (unexpected version or modified script)')
    end
  end
end
