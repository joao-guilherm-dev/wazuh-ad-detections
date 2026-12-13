# wazuh-ad-detections

![CI](https://github.com/joao-guilherm-dev/wazuh-ad-detections/actions/workflows/ci.yml/badge.svg)
![Wazuh](https://img.shields.io/badge/Wazuh-4.14-blue)
![Sigma](https://img.shields.io/badge/Sigma-rules-orange)
![MITRE ATT&CK](https://img.shields.io/badge/MITRE-ATT%26CK-red)
![License](https://img.shields.io/badge/license-MIT-green)

**Detection-as-code for the most common Active Directory attacks.** Nine
detections, each shipped as a **Wazuh rule** (ready to deploy) *and* a portable
**Sigma rule**, every one mapped to MITRE ATT&CK — and every one tested
automatically in CI, so a green badge means the detections actually fire.

> *PT-BR: Detecção como código para ataques comuns de Active Directory. Cada
> detecção vem como regra do Wazuh e em Sigma, mapeada no MITRE ATT&CK e testada
> no CI contra logs de exemplo positivos e negativos.*

## Why it exists

"I installed Wazuh" is not a detection engineering portfolio. This repo shows the
next step: writing the rules that catch real attacks, and **proving they work**
with positive and negative sample events checked on every push — the way mature
SOC teams treat detections as code.

It is the defensive half of a pair: [**ADShield**](https://github.com/joao-guilherm-dev/ADShield)
finds the weak spots in Active Directory; these rules detect when someone abuses
them.

## Detections

| Detection | ATT&CK | Tactic | Wazuh rule |
|---|---|---|---|
| [Kerberoasting](docs/detections/kerberoasting.md) | [T1558.003](https://attack.mitre.org/techniques/T1558/003/) | Credential Access | `100010` |
| [AS-REP Roasting](docs/detections/asrep_roasting.md) | [T1558.004](https://attack.mitre.org/techniques/T1558/004/) | Credential Access | `100011` |
| [DCSync](docs/detections/dcsync.md) | [T1003.006](https://attack.mitre.org/techniques/T1003/006/) | Credential Access | `100012` |
| [Privileged Group Addition](docs/detections/privileged_group_addition.md) | [T1098](https://attack.mitre.org/techniques/T1098/) | Persistence | `100013` |
| [Guest Account Enabled](docs/detections/guest_account_enabled.md) | [T1078.001](https://attack.mitre.org/techniques/T1078/001/) | Persistence | `100014` |
| [Security Log Cleared](docs/detections/security_log_cleared.md) | [T1070.001](https://attack.mitre.org/techniques/T1070/001/) | Defense Evasion | `100015` |
| [Suspicious Scheduled Task](docs/detections/suspicious_scheduled_task.md) | [T1053.005](https://attack.mitre.org/techniques/T1053/005/) | Persistence | `100016` |
| [PowerShell Encoded Command](docs/detections/powershell_encoded_command.md) | [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | Execution | `100017` |
| [AD Reconnaissance](docs/detections/domain_recon.md) | [T1087.002](https://attack.mitre.org/techniques/T1087/002/) | Discovery | `100018` |

## How it works

```
Windows event ──▶ Sigma rule (portable)   ──▶ any SIEM
               └▶ Wazuh rule (deployable)  ──▶ Wazuh alert
                        ▲
         sample events (positive + negative)
                        │
     CI proves each rule fires on attacks and stays quiet on benign logs
```

Each detection has one source of truth — a set of **sample events** — checked two
ways in CI:

1. **Detection logic** (`tests/test_detections.py`): a lightweight Sigma
   evaluator runs every rule against its positive and negative samples. Positives
   must fire, negatives must not.
2. **Real Wazuh engine** (`tests/run_logtest.py`): the samples are converted to
   the Windows `eventchannel` format and pushed through `wazuh-logtest` inside a
   `wazuh/wazuh-manager:4.14` container, asserting the right rule id triggers.

Sigma rules are also parsed and compiled to a backend query with
[pySigma](https://github.com/SigmaHQ/pySigma) to guarantee they are well-formed.

## Repository layout

```
rules/
  wazuh/local_rules.xml     # deploy to /var/ossec/etc/rules/ on the manager
  sigma/*.yml               # portable Sigma, one file per detection
samples/<detection>/        # positive_*.json (fire) and negative_*.json (silent)
tests/
  sigma_eval.py             # minimal Sigma evaluator
  test_detections.py        # pytest: logic vs samples
  validate_sigma.py         # pySigma parse + MITRE tag + compile
  eventchannel.py           # sample -> Wazuh eventchannel JSON
  run_logtest.py            # real wazuh-logtest assertions
docs/detections/*.md        # one page per detection
.github/workflows/ci.yml    # the two CI jobs above
```

## Deploy to Wazuh

The detections rely on the agent forwarding Windows **Security** and **Sysmon**
logs via `eventchannel` (the default for the Windows agent). Then, on the
manager:

```bash
cp rules/wazuh/local_rules.xml /var/ossec/etc/rules/local_rules.xml
chown wazuh:wazuh /var/ossec/etc/rules/local_rules.xml
/var/ossec/bin/wazuh-control restart
```

The Sysmon-based detections (PowerShell encoded command, AD reconnaissance) need
[Sysmon](https://learn.microsoft.com/sysinternals/downloads/sysmon) installed on
the endpoints and collected by the agent.

## Run the tests locally

```bash
pip install -r requirements.txt
python tests/make_samples.py
cd tests && python -m pytest -q      # detection logic
python ../tests/validate_sigma.py    # Sigma validation
```

## Responsible use

The simulation commands in `docs/` are for a **lab you own and control**. Run
them only against the isolated AD lab (see ADShield's `lab/` script), never
against production or any domain you are not authorised to test.

## Author

**João Guilherme**, Windows sysadmin in São Luís/MA, focused on automation,
security and data. [github.com/joao-guilherm-dev](https://github.com/joao-guilherm-dev)

License [MIT](LICENSE).
