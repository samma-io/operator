"""Unit tests for operator/code/jobspec.py.

Run from anywhere:

    python3 -m unittest discover -s operator/tests -t operator

No cluster, no network and no kubernetes client: the builders return plain
dictionaries and the tests inspect those.
"""

import json
import os
import re
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
OPERATOR_DIR = os.path.dirname(HERE)
REPO_DIR = os.path.dirname(OPERATOR_DIR)
CODE_DIR = os.path.join(OPERATOR_DIR, "code")
if CODE_DIR not in sys.path:
    sys.path.insert(0, CODE_DIR)

import jobspec  # noqa: E402

DNS_LABEL = re.compile(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")
LABEL_VALUE = re.compile(r"^(([A-Za-z0-9][-A-Za-z0-9_.]{0,61})?[A-Za-z0-9])?$")

OWNER = jobspec.owner_reference("samma.io/v1", "Scanner", "my-scanner", "0000-uid")
ENV = {"SAMMA_IO_ID": "12345", "NATS_URL": "nats://nats:4222"}


def settings(**overrides):
    return jobspec.Settings(**overrides)


def run(scanner, template=None):
    runs, unknown = jobspec.resolve_runs([scanner if template is None else "{0}/{1}".format(scanner, template)])
    assert not unknown, unknown
    assert len(runs) == 1, runs
    return runs[0]


def container_of(job):
    return job["spec"]["template"]["spec"]["containers"][0]


def env_dict(container):
    return {item["name"]: item["value"] for item in container["env"]}


class SettingsTests(unittest.TestCase):
    def test_defaults(self):
        s = jobspec.Settings.from_env({})
        self.assertEqual(s.namespace, "samma-io")
        self.assertEqual(s.scanner_service_account, "samma-scanner")
        self.assertEqual(s.max_concurrent_scans, 2)
        self.assertEqual(s.scan_deadline_seconds, 900)
        self.assertEqual(s.ttl_seconds_after_finished, 3600)
        self.assertFalse(s.nmap_raw_sockets)
        self.assertEqual(s.run_as_user, 1000)
        self.assertEqual(s.image_prefix, "")
        self.assertEqual(s.image_overrides, {})
        self.assertEqual(s.resources, jobspec.DEFAULT_RESOURCES)
        self.assertEqual(s.default_schedule, "0 0 * * 0")
        self.assertFalse(s.legacy_base_scanner)
        self.assertIsNone(s.allowed_scanners)

    def test_values_from_environment(self):
        s = jobspec.Settings.from_env({
            "SAMMA_NAMESPACE": "scans",
            "SAMMA_MAX_CONCURRENT_SCANS": "5",
            "SAMMA_SCAN_DEADLINE_SECONDS": "60",
            "SAMMA_JOB_TTL_SECONDS": "0",
            "SAMMA_NMAP_RAW_SOCKETS": "true",
            "SAMMA_SCANNER_RUN_AS_USER": "10001",
            "SAMMA_SCANNER_IMAGE_PREFIX": "registry.example/samma/",
            "SAMMA_SCANNER_IMAGE_TAG": "v1.2.3",
            "SAMMA_SCANNER_IMAGE_PULL_POLICY": "IfNotPresent",
            "SAMMA_SCANNER_IMAGE_NMAP": "registry.example/nmap:v9",
            "SAMMA_SCANNER_IMAGE_HTTP_HEADERS_SCANNER": "registry.example/hh:v9",
            "SAMMA_SCANNER_CPU_LIMIT": "2",
            "SAMMA_IO_WEEKLY_SCHEDULE": "0 3 * * 1",
            "SAMMA_LEGACY_BASE_SCANNER": "true",
        })
        self.assertEqual(s.namespace, "scans")
        self.assertEqual(s.max_concurrent_scans, 5)
        self.assertEqual(s.scan_deadline_seconds, 60)
        self.assertEqual(s.ttl_seconds_after_finished, 0)
        self.assertTrue(s.nmap_raw_sockets)
        self.assertEqual(s.run_as_user, 10001)
        self.assertEqual(s.image_prefix, "registry.example/samma")
        self.assertEqual(s.image_tag, "v1.2.3")
        self.assertEqual(s.image_pull_policy, "IfNotPresent")
        self.assertEqual(s.image_overrides, {"nmap": "registry.example/nmap:v9", "http-headers-scanner": "registry.example/hh:v9"})
        self.assertEqual(s.resources["limits"]["cpu"], "2")
        self.assertEqual(s.resources["requests"]["cpu"], "100m")
        self.assertEqual(s.default_schedule, "0 3 * * 1")
        self.assertTrue(s.legacy_base_scanner)

    def test_bad_numbers_and_words_fall_back(self):
        s = jobspec.Settings.from_env({
            "SAMMA_MAX_CONCURRENT_SCANS": "many",
            "SAMMA_SCAN_DEADLINE_SECONDS": "-5",
            "SAMMA_NMAP_RAW_SOCKETS": "maybe",
            "SAMMA_SCANNER_RUN_AS_USER": "0",
        })
        self.assertEqual(s.max_concurrent_scans, 2)
        self.assertEqual(s.scan_deadline_seconds, 1)
        self.assertFalse(s.nmap_raw_sockets)
        self.assertEqual(s.run_as_user, 1)

    def test_default_schedule_must_be_a_schedule(self):
        for value in ("0 3 * * 1", "@daily", "*/30 * * * *"):
            with self.subTest(value=value):
                self.assertEqual(jobspec.Settings.from_env({"SAMMA_IO_WEEKLY_SCHEDULE": value}).default_schedule, value)
        # "none" is what a Scanner says to get the default; as the default it
        # would mean no schedule at all. Anything CronJob would refuse falls
        # back too, instead of every CronJob create failing.
        for value in ("none", "", "  ", "weekly", "0 0 * *", "0 0 * * 0; rm", "@reboot"):
            with self.subTest(value=value):
                self.assertEqual(jobspec.Settings.from_env({"SAMMA_IO_WEEKLY_SCHEDULE": value}).default_schedule, "0 0 * * 0")


PASSIVE = "tls-scanner,http-headers-scanner,http-redirect-scanner,dns-scanner,whois-scanner"


class AllowedScannersTests(unittest.TestCase):
    def test_unset_or_empty_allows_every_scanner(self):
        for env in ({}, {"SAMMA_ALLOWED_SCANNERS": ""}, {"SAMMA_ALLOWED_SCANNERS": " , ,"}):
            with self.subTest(env=env):
                s = jobspec.Settings.from_env(env)
                self.assertIsNone(s.allowed_scanners)
                for name in jobspec.SCANNERS:
                    self.assertTrue(jobspec.scanner_allowed(name, s), name)

    def test_list_is_parsed_and_trimmed(self):
        s = jobspec.Settings.from_env({"SAMMA_ALLOWED_SCANNERS": " tls-scanner , dns-scanner,"})
        self.assertEqual(s.allowed_scanners, frozenset({"tls-scanner", "dns-scanner"}))

    def test_passive_list_refuses_every_active_scanner(self):
        s = jobspec.Settings.from_env({"SAMMA_ALLOWED_SCANNERS": PASSIVE})
        for name in PASSIVE.split(","):
            self.assertTrue(jobspec.scanner_allowed(name, s), name)
        for name in ("port-scanner", "ssh-banner-scanner", "traceroute-scanner", "nmap", "nikto", "tsunami", "base"):
            self.assertFalse(jobspec.scanner_allowed(name, s), name)

    def test_split_keeps_allowed_runs_and_names_refused_scanners_once(self):
        s = jobspec.Settings.from_env({"SAMMA_ALLOWED_SCANNERS": PASSIVE})
        runs, unknown = jobspec.resolve_runs(["tls-scanner", "port-scanner", "nmap", "dns-scanner", "nmap/http"])
        self.assertEqual(unknown, [])
        kept, refused = jobspec.split_allowed(runs, s)
        self.assertEqual([spec.name for spec, _ in kept], ["tls-scanner", "dns-scanner"])
        # nmap brings three variants plus nmap/http again; it is named once.
        self.assertEqual(refused, ["port-scanner", "nmap"])

    def test_split_with_nothing_allowed_returns_no_runs(self):
        s = jobspec.Settings.from_env({"SAMMA_ALLOWED_SCANNERS": "tls-scanner"})
        runs, _ = jobspec.resolve_runs(["port-scanner", "traceroute-scanner"])
        kept, refused = jobspec.split_allowed(runs, s)
        self.assertEqual(kept, [])
        self.assertEqual(refused, ["port-scanner", "traceroute-scanner"])

    def test_split_without_a_list_changes_nothing(self):
        s = jobspec.Settings.from_env({})
        runs, _ = jobspec.resolve_runs(["port-scanner", "nmap"])
        kept, refused = jobspec.split_allowed(runs, s)
        self.assertEqual(kept, runs)
        self.assertEqual(refused, [])


class ResolveRunsTests(unittest.TestCase):
    def test_nmap_has_three_variants(self):
        runs, unknown = jobspec.resolve_runs(["nmap"])
        self.assertEqual(unknown, [])
        self.assertEqual([v.name for _, v in runs], ["port", "http", "tls"])
        self.assertEqual([v.container for _, v in runs], ["nmap-portscanner", "nmap-httprecon", "nmap-tls"])

    def test_slash_selects_one_variant(self):
        runs, _ = jobspec.resolve_runs(["nmap/http"])
        self.assertEqual([(s.name, v.name) for s, v in runs], [("nmap", "http")])

    def test_templates_filter_every_scanner_by_variant_name(self):
        # The old operator filtered template files by stem for every scanner,
        # so nikto (stem "nikto") was skipped when templates named only nmap
        # variants. That behaviour is kept.
        runs, _ = jobspec.resolve_runs(["nmap", "nikto"], templates=["port", "nikto"])
        self.assertEqual([(s.name, v.name) for s, v in runs], [("nmap", "port"), ("nikto", "nikto")])
        runs, _ = jobspec.resolve_runs(["nmap", "nikto"], templates=["http"])
        self.assertEqual([(s.name, v.name) for s, v in runs], [("nmap", "http")])

    def test_unknown_scanners_are_reported_not_raised(self):
        runs, unknown = jobspec.resolve_runs(["nikto", "zap", "nope/x"])
        self.assertEqual([(s.name, v.name) for s, v in runs], [("nikto", "nikto")])
        self.assertEqual(unknown, ["zap", "nope/x"])

    def test_duplicates_collapse(self):
        runs, _ = jobspec.resolve_runs(["nmap/port", "nmap", "nikto", "nikto"])
        self.assertEqual(len(runs), 4)

    def test_every_table_entry_is_well_formed(self):
        for name, spec in jobspec.SCANNERS.items():
            with self.subTest(scanner=name):
                self.assertRegex(name, DNS_LABEL)
                self.assertIn(":", spec.image.rsplit("/", 1)[-1], "image needs a tag")
                for variant in spec.variants:
                    self.assertRegex(variant.name, DNS_LABEL)
                    self.assertRegex(variant.container, DNS_LABEL)


class NamingTests(unittest.TestCase):
    def test_names_are_short_valid_labels(self):
        long_host = "a" * 63 + "." + "b" * 63 + "." + "c" * 63 + "." + "d" * 61
        for target in ("www.example.com", "2001:db8::1", "10.0.0.1", long_host):
            for scanner, variant in (("nmap", "port"), ("http-redirect-scanner", "http-redirect-scanner"), ("tsunami", "tsunami")):
                name = jobspec.object_name(scanner, variant, target)
                with self.subTest(target=target, name=name):
                    self.assertRegex(name, DNS_LABEL)
                    self.assertLessEqual(len(name), 63)

    def test_name_layout(self):
        digest = jobspec.target_hash("www.example.com")
        self.assertRegex(digest, r"^[0-9a-f]{8}$")
        self.assertEqual(jobspec.object_name("nmap", "port", "www.example.com"), "nmap-port-" + digest)
        self.assertEqual(jobspec.object_name("nikto", "nikto", "www.example.com"), "nikto-" + digest)
        self.assertEqual(jobspec.object_name("nikto", None, "www.example.com"), "nikto-" + digest)

    def test_tenants_get_their_own_names(self):
        """operator#14: two tenants on one host must not share a Job."""
        plain = jobspec.object_name("nmap", "port", "www.example.com")
        self.assertEqual(jobspec.object_name("nmap", "port", "www.example.com", None), plain)
        self.assertEqual(jobspec.object_name("nmap", "port", "www.example.com", ""), plain)
        a = jobspec.object_name("nmap", "port", "www.example.com", "tenant-a")
        b = jobspec.object_name("nmap", "port", "www.example.com", "tenant-b")
        self.assertNotEqual(a, plain)
        self.assertNotEqual(a, b)
        self.assertRegex(a, DNS_LABEL)
        self.assertEqual(a, jobspec.object_name("nmap", "port", "www.example.com", "tenant-a"))

    def test_hash_is_deterministic_and_distinguishes_targets(self):
        self.assertEqual(jobspec.target_hash("a.example"), jobspec.target_hash("a.example"))
        self.assertNotEqual(jobspec.target_hash("a.example"), jobspec.target_hash("b.example"))

    def test_legacy_names(self):
        self.assertEqual(jobspec.legacy_names("nmap", "http", "www.example.com"), ["nmap-www-example-com", "nmap-www-example-com-http"])
        self.assertEqual(jobspec.legacy_names("nikto", "nikto", "www.example.com"), ["nikto-www-example-com", "nikto-www-example-com-nikto"])
        self.assertEqual(jobspec.legacy_names("nikto", None, "www.example.com"), ["nikto-www-example-com", "nikto-www-example-com-nikto"])

    def test_legacy_ingress_scanner_name(self):
        self.assertEqual(jobspec.legacy_ingress_scanner_name("nmap", "http", "www.example.com"), "nmap-www-example-com-http")
        self.assertEqual(jobspec.legacy_ingress_scanner_name("nikto", None, "www.nikto"), "nikto-www-nikto")

    def test_label_value(self):
        self.assertEqual(jobspec.label_value("my-ingress"), "my-ingress")
        long_name = "ingress-" + "x" * 80
        short = jobspec.label_value(long_name)
        self.assertRegex(short, LABEL_VALUE)
        self.assertLessEqual(len(short), 63)
        self.assertNotEqual(short, jobspec.label_value(long_name + "y"))
        self.assertRegex(jobspec.label_value("ends-with-dash-" + "x" * 60), LABEL_VALUE)


class CronScheduleTests(unittest.TestCase):
    def test_default_schedule_gets_a_hashed_minute(self):
        for schedule in ("0 0 * * 0", "none", "", None):
            with self.subTest(schedule=schedule):
                result = jobspec.cron_schedule(schedule, "www.example.com")
                fields = result.split()
                self.assertEqual(len(fields), 5)
                self.assertEqual(fields[1:], ["0", "*", "*", "0"])
                self.assertTrue(0 <= int(fields[0]) <= 59)

    def test_offset_depends_on_target_and_is_stable(self):
        a = jobspec.cron_schedule("0 0 * * 0", "a.example.com")
        self.assertEqual(a, jobspec.cron_schedule("0 0 * * 0", "a.example.com"))
        minutes = {jobspec.cron_schedule("0 0 * * 0", "host{0}.example.com".format(i)).split()[0] for i in range(40)}
        self.assertGreater(len(minutes), 10)

    def test_user_schedule_is_kept(self):
        self.assertEqual(jobspec.cron_schedule("0 3 * * 1", "a.example.com"), "0 3 * * 1")
        self.assertEqual(jobspec.cron_schedule("@daily", "a.example.com"), "@daily")

    def test_minute_key_spreads_the_scanners_of_one_target(self):
        # build_cronjob keys the minute on the CronJob name, so a profile's
        # scanners against one host do not all fire in the same minute.
        names = ["{0}-{1}".format(scanner, jobspec.target_hash("a.example.com")) for scanner in sorted(jobspec.SCANNERS)]
        minutes = {jobspec.cron_schedule("none", "a.example.com", minute_key=name).split()[0] for name in names}
        self.assertGreater(len(minutes), len(names) // 2)
        self.assertEqual(
            jobspec.cron_schedule("none", "a.example.com", minute_key="nmap-port-1234abcd"),
            jobspec.cron_schedule("none", "b.example.com", minute_key="nmap-port-1234abcd"),
        )
        self.assertEqual(jobspec.cron_schedule("0 3 * * 1", "a.example.com", minute_key="x"), "0 3 * * 1")

    def test_custom_default_from_settings(self):
        result = jobspec.cron_schedule("none", "a.example.com", default_schedule="0 4 * * 6")
        self.assertEqual(result.split()[1:], ["4", "*", "*", "6"])
        # A default that is not five fields cannot be offset and is returned as is.
        self.assertEqual(jobspec.cron_schedule("none", "a.example.com", default_schedule="@weekly"), "@weekly")


class ScannerEnvTests(unittest.TestCase):
    DEFAULTS = {"SAMMA_IO_ID": "default-id", "SAMMA_IO_TAGS": "['samma']", "NATS_URL": "nats://nats:4222", "NATS_ENABLED": "True", "NATS_SUBJECT": "samma-io.scan"}

    def test_absent_field_sets_nothing_empty_field_uses_default(self):
        env = jobspec.scanner_env({"samma_io_id": "", "samma_io_tags": ["a", "b"]}, self.DEFAULTS)
        self.assertEqual(env["SAMMA_IO_ID"], "default-id")
        self.assertEqual(env["SAMMA_IO_TAGS"], "['a', 'b']")
        self.assertNotIn("SAMMA_IO_JSON", env)
        self.assertNotIn("WRITE_TO_FILE", env)

    def test_nats_is_always_present_and_values_are_strings(self):
        env = jobspec.scanner_env({}, self.DEFAULTS)
        self.assertEqual(env["NATS_URL"], "nats://nats:4222")
        self.assertEqual(env["NATS_ENABLED"], "True")
        self.assertTrue(all(isinstance(v, str) for v in env.values()))

    def test_nats_comes_from_the_operator_never_from_the_scanner(self):
        # operator#2: the NATS URL and subject are chart values. A Scanner
        # spec naming them (in any spelling) changes nothing.
        spec = {"NATS_URL": "nats://evil.example:4222", "nats_url": "nats://evil.example:4222",
                "NATS_SUBJECT": "other", "nats_subject": "other", "natsUrl": "nats://evil.example:4222"}
        env = jobspec.scanner_env(spec, dict(self.DEFAULTS, NATS_URL="nats://nats.external.example:4222"))
        self.assertEqual(env["NATS_URL"], "nats://nats.external.example:4222")
        self.assertEqual(env["NATS_SUBJECT"], "samma-io.scan")
        self.assertEqual(set(env), {"NATS_URL", "NATS_ENABLED", "NATS_SUBJECT"})

    def test_elasticsearch_default(self):
        self.assertEqual(jobspec.scanner_env({"elasticsearch": ""}, self.DEFAULTS)["ELASTICSEARCH"], "elasticsearch")
        self.assertEqual(jobspec.scanner_env({"elasticsearch": "es.example"}, self.DEFAULTS)["ELASTICSEARCH"], "es.example")


class ImageTests(unittest.TestCase):
    def test_default_override_and_prefix(self):
        nmap = jobspec.SCANNERS["nmap"]
        dns = jobspec.SCANNERS["dns-scanner"]
        self.assertEqual(jobspec.image_for(nmap, settings()), "ghcr.io/samma-io/nmap:sha-6e0042c")
        self.assertEqual(jobspec.image_for(jobspec.SCANNERS["nikto"], settings()), "ghcr.io/samma-io/nikto:sha-362c174")
        self.assertEqual(jobspec.image_for(nmap, settings(image_overrides={"nmap": "r.example/nmap:v9"})), "r.example/nmap:v9")
        self.assertEqual(jobspec.image_for(nmap, settings(image_prefix="r.example/mirror/")), "r.example/mirror/nmap:sha-6e0042c")
        self.assertEqual(jobspec.image_for(nmap, settings(image_prefix="r.example", image_tag="t1")), "r.example/nmap:t1")
        self.assertEqual(jobspec.image_for(dns, settings(image_prefix="ghcr.io/mirror", image_tag="2026.10")), "ghcr.io/mirror/detect-dns-scanner:2026.10")
        self.assertEqual(jobspec.image_for(jobspec.SCANNERS["base"], settings(image_prefix="r.example")), "r.example/base:latest")

    def test_tsunami_and_base_keep_their_images(self):
        self.assertEqual(jobspec.SCANNERS["tsunami"].image, "sammascanner/tsunami:v0.1")
        self.assertEqual(jobspec.SCANNERS["base"].image, "sammascanner/base:latest")

    def test_classic_pins_match_chart_and_manifest(self):
        # The chart (scanners.classicTags) and the raw manifest
        # (SAMMA_SCANNER_IMAGE_<NAME>) pin the same builds as the table.
        with open(os.path.join(REPO_DIR, "helm", "samma-operator", "values.yaml")) as f:
            values = f.read()
        with open(os.path.join(REPO_DIR, "manifest", "samma-operator.yaml")) as f:
            manifest = f.read()
        block = re.search(r"^  classicTags:\n((?:    .*\n)+)", values, re.M)
        self.assertIsNotNone(block, "scanners.classicTags missing from values.yaml")
        tags = dict(re.findall(r"^    ([a-z0-9-]+): (\S+)$", block.group(1), re.M))
        self.assertEqual(tags, jobspec.CLASSIC_TAGS)
        for name, tag in jobspec.CLASSIC_TAGS.items():
            with self.subTest(scanner=name):
                self.assertEqual(jobspec.SCANNERS[name].image, "ghcr.io/samma-io/{0}:{1}".format(name, tag))
                env = "SAMMA_SCANNER_IMAGE_{0}".format(name.upper().replace("-", "_"))
                match = re.search(r"- name: {0}\n\s+value: \"([^\"]+)\"".format(env), manifest)
                self.assertIsNotNone(match, env + " missing from the manifest")
                self.assertEqual(match.group(1), jobspec.SCANNERS[name].image)

    def test_basic_scanner_pin_matches_chart_and_manifest(self):
        image = "ghcr.io/samma-io/samma-basic-scanner:" + jobspec.BASIC_SCANNER_TAG
        self.assertEqual(jobspec.SCANNERS["basic-scanner"].image, image)
        with open(os.path.join(REPO_DIR, "helm", "samma-operator", "values.yaml")) as f:
            self.assertIn("\n  basicTag: %s\n" % jobspec.BASIC_SCANNER_TAG, f.read())
        with open(os.path.join(REPO_DIR, "manifest", "samma-operator.yaml")) as f:
            self.assertIn('value: "%s"' % image, f.read())

    def test_override_wins_over_prefix(self):
        nmap = jobspec.SCANNERS["nmap"]
        s = settings(image_prefix="ghcr.io/x", image_overrides={"nmap": "r.example/nmap:v9"})
        self.assertEqual(jobspec.image_for(nmap, s), "r.example/nmap:v9")


class TenantJobTests(unittest.TestCase):
    def test_job_and_cronjob_are_keyed_by_samma_io_id(self):
        spec, variant = run("dns-scanner")
        for build in (
            lambda sid: jobspec.build_job(spec, variant, "www.example.com", ENV, settings(), owner=OWNER, samma_io_id=sid),
            lambda sid: jobspec.build_cronjob(spec, variant, "www.example.com", ENV, settings(), "none", owner=OWNER, samma_io_id=sid),
        ):
            a, b, none = build("tenant-a"), build("tenant-b"), build(None)
            self.assertNotEqual(a["metadata"]["name"], b["metadata"]["name"])
            self.assertEqual(a["metadata"]["name"], jobspec.object_name("dns-scanner", variant.name, "www.example.com", "tenant-a"))
            self.assertEqual(a["metadata"]["annotations"][jobspec.ANNOTATION_SAMMA_IO_ID], "tenant-a")
            self.assertEqual(none["metadata"]["name"], jobspec.object_name("dns-scanner", variant.name, "www.example.com"))
            self.assertNotIn(jobspec.ANNOTATION_SAMMA_IO_ID, none["metadata"]["annotations"])


class BuildJobTests(unittest.TestCase):
    def setUp(self):
        self.settings = settings()
        spec, variant = run("dns-scanner")
        self.job = jobspec.build_job(spec, variant, "www.example.com", ENV, self.settings, owner=OWNER, scanner_name="my-scanner")

    def test_basic_scanner_job(self):
        spec, variant = run("basic-scanner")
        self.assertTrue(spec.reports)
        job = jobspec.build_job(spec, variant, "www.example.com", ENV, self.settings, owner=OWNER)
        container = container_of(job)
        self.assertEqual(container["name"], "basic-scanner")
        self.assertEqual(env_dict(container)["TARGET"], "www.example.com")
        self.assertNotIn("command", container)

    def test_shape(self):
        job = self.job
        self.assertEqual(job["apiVersion"], "batch/v1")
        self.assertEqual(job["kind"], "Job")
        self.assertEqual(job["metadata"]["name"], "dns-scanner-" + jobspec.target_hash("www.example.com"))
        self.assertEqual(job["metadata"]["namespace"], "samma-io")
        self.assertEqual(job["metadata"]["ownerReferences"], [OWNER])
        self.assertEqual(job["metadata"]["annotations"][jobspec.ANNOTATION_TARGET], "www.example.com")
        self.assertEqual(job["metadata"]["annotations"][jobspec.ANNOTATION_SCANNER_NAME], "my-scanner")
        self.assertEqual(job["spec"]["backoffLimit"], 1)
        self.assertEqual(job["spec"]["activeDeadlineSeconds"], 900)
        self.assertEqual(job["spec"]["ttlSecondsAfterFinished"], 3600)
        json.dumps(job)  # serialisable

    def test_labels(self):
        labels = self.job["metadata"]["labels"]
        self.assertEqual(labels[jobspec.LABEL_MANAGED_BY], "samma-operator")
        self.assertEqual(labels[jobspec.LABEL_SCANNER], "dns-scanner")
        self.assertEqual(labels[jobspec.LABEL_TEMPLATE], "dns-scanner")
        self.assertEqual(labels[jobspec.LABEL_TARGET_HASH], jobspec.target_hash("www.example.com"))
        self.assertEqual(labels[jobspec.LABEL_SCANNER_UID], "0000-uid")
        self.assertEqual(self.job["spec"]["template"]["metadata"]["labels"], labels)
        for value in labels.values():
            self.assertRegex(value, LABEL_VALUE)

    def test_pod_hygiene(self):
        pod = self.job["spec"]["template"]["spec"]
        self.assertEqual(pod["restartPolicy"], "Never")
        self.assertEqual(pod["serviceAccountName"], "samma-scanner")
        self.assertIs(pod["automountServiceAccountToken"], False)
        self.assertEqual(pod["securityContext"], {"runAsNonRoot": True, "runAsUser": 1000, "seccompProfile": {"type": "RuntimeDefault"}})
        self.assertEqual([v["name"] for v in pod["volumes"]], ["out", "tmp"])
        self.assertTrue(all("emptyDir" in v for v in pod["volumes"]))
        container = pod["containers"][0]
        self.assertEqual(container["securityContext"], {
            "allowPrivilegeEscalation": False,
            "privileged": False,
            "readOnlyRootFilesystem": True,
            "runAsNonRoot": True,
            "capabilities": {"drop": ["ALL"]},
        })
        self.assertEqual([m["mountPath"] for m in container["volumeMounts"]], ["/out", "/tmp"])
        self.assertEqual(container["resources"], jobspec.DEFAULT_RESOURCES)
        self.assertNotIn("imagePullPolicy", container)

    def test_container_env(self):
        container = container_of(self.job)
        self.assertEqual(container["name"], "dns-scanner")
        self.assertEqual(container["image"], "ghcr.io/samma-io/detect-dns-scanner:latest")
        self.assertEqual(container["env"][:2], [{"name": "TARGET", "value": "www.example.com"}, {"name": "SAMMA_IO_SCANNER", "value": "dns-scanner"}])
        self.assertEqual(env_dict(container)["SAMMA_IO_ID"], "12345")
        self.assertNotIn("command", container)
        self.assertNotIn("args", container)

    def test_http_headers_scanner_gets_https_and_its_port(self):
        # detect up to 2.0.1 let config.yaml's port 80 beat the HTTPS default
        # when only HTTPS was set, so the port is passed along with it.
        spec, variant = run("http-headers-scanner")
        job = jobspec.build_job(spec, variant, "www.example.com", ENV, self.settings, owner=OWNER)
        env = env_dict(container_of(job))
        self.assertEqual((env["HTTPS"], env["PORT"]), ("True", "443"))
        self.assertEqual(jobspec.DETECT_ENV, {"http-headers-scanner": {"HTTPS": "True", "PORT": "443"}},
                         "every other detect scanner runs on its image defaults")

    def test_waf_scanner_is_a_detect_scanner(self):
        self.assertIn("waf-scanner", jobspec.DETECT_SCANNERS)
        spec, variant = run("waf-scanner")
        job = jobspec.build_job(spec, variant, "www.example.com", ENV, self.settings, owner=OWNER)
        container = container_of(job)
        self.assertEqual(container["name"], "waf-scanner")
        self.assertEqual(container["image"], "ghcr.io/samma-io/detect-waf-scanner:latest")
        self.assertEqual(env_dict(container)["TARGET"], "www.example.com")
        self.assertNotIn("command", container)

    def test_waf_scanner_is_in_the_detect_all_and_default_profiles(self):
        # The profiles live in a dict literal inside init_operator(), which
        # imports kopf, so read the source instead of importing it.
        import os
        path = os.path.join(os.path.dirname(__file__), "..", "code", "operator_handler.py")
        with open(path) as handle:
            source = handle.read()
        for profile in ("default", "detect", "all"):
            with self.subTest(profile=profile):
                line = [l for l in source.splitlines() if l.strip().startswith('"%s":' % profile)][0]
                self.assertIn("waf-scanner", line.split(":", 1)[1].strip().strip(",").strip('"').split(","))
        for profile in ("web", "network", "dns", "classic", "full"):
            with self.subTest(profile=profile):
                line = [l for l in source.splitlines() if l.strip().startswith('"%s":' % profile)][0]
                self.assertNotIn("waf-scanner", line)

    def test_browser_scanner_gets_resources_shm_and_env(self):
        self.assertIn("external-resources-scanner", jobspec.BROWSER_SCANNERS)
        spec, variant = run("external-resources-scanner")
        self.assertTrue(spec.browser and spec.reports)
        job = jobspec.build_job(spec, variant, "www.example.com", ENV, self.settings, owner=OWNER)
        container = container_of(job)
        self.assertEqual(container["resources"], jobspec.DEFAULT_BROWSER_RESOURCES)
        self.assertNotEqual(container["resources"], self.settings.resources)
        mounts = {m["name"]: m["mountPath"] for m in container["volumeMounts"]}
        self.assertEqual(mounts, {"out": "/out", "tmp": "/tmp", "shm": "/dev/shm"})
        pod = job["spec"]["template"]["spec"]
        shm = [v for v in pod["volumes"] if v["name"] == "shm"][0]
        self.assertEqual(shm["emptyDir"], {"medium": "Memory", "sizeLimit": "256Mi"})
        env = env_dict(container)
        self.assertEqual(env["BROWSER_NO_SANDBOX"], "1")
        self.assertEqual(env["HOME"], "/tmp")
        self.assertEqual(env["TARGET"], "www.example.com")

    def test_browser_scanner_keeps_the_locked_down_pod(self):
        spec, variant = run("external-resources-scanner")
        job = jobspec.build_job(spec, variant, "www.example.com", ENV, self.settings, owner=OWNER)
        container = container_of(job)
        ctx = container["securityContext"]
        self.assertEqual(ctx["capabilities"], {"drop": ["ALL"]})
        self.assertFalse(ctx["allowPrivilegeEscalation"])
        self.assertFalse(ctx["privileged"])
        self.assertTrue(ctx["readOnlyRootFilesystem"])
        self.assertTrue(ctx["runAsNonRoot"])
        pod = job["spec"]["template"]["spec"]
        self.assertEqual(pod["securityContext"]["seccompProfile"], {"type": "RuntimeDefault"})
        self.assertFalse(pod["automountServiceAccountToken"])
        self.assertNotIn("hostNetwork", pod)
        self.assertNotIn("sidecars", job["spec"]["template"])
        self.assertEqual(len(pod["containers"]), 1)

    def test_browser_settings_come_from_the_environment(self):
        s = jobspec.Settings.from_env({
            "SAMMA_BROWSER_CPU_REQUEST": "500m", "SAMMA_BROWSER_MEMORY_REQUEST": "768Mi",
            "SAMMA_BROWSER_CPU_LIMIT": "2", "SAMMA_BROWSER_MEMORY_LIMIT": "2Gi",
            "SAMMA_BROWSER_SHM_SIZE": "512Mi",
        })
        self.assertEqual(s.browser_resources, {"requests": {"cpu": "500m", "memory": "768Mi"}, "limits": {"cpu": "2", "memory": "2Gi"}})
        self.assertEqual(s.browser_shm_size, "512Mi")
        spec, variant = run("external-resources-scanner")
        job = jobspec.build_job(spec, variant, "www.example.com", ENV, s, owner=OWNER)
        shm = [v for v in job["spec"]["template"]["spec"]["volumes"] if v["name"] == "shm"][0]
        self.assertEqual(shm["emptyDir"]["sizeLimit"], "512Mi")
        defaults = jobspec.Settings.from_env({})
        self.assertEqual(defaults.browser_resources, jobspec.DEFAULT_BROWSER_RESOURCES)
        self.assertEqual(defaults.browser_shm_size, "256Mi")

    def test_other_scanners_get_no_shm_and_the_normal_resources(self):
        for name in ("tls-scanner", "waf-scanner", "dns-scanner"):
            with self.subTest(name=name):
                spec, variant = run(name)
                job = jobspec.build_job(spec, variant, "www.example.com", ENV, self.settings, owner=OWNER)
                container = container_of(job)
                self.assertEqual(container["resources"], self.settings.resources)
                self.assertNotIn("shm", [v["name"] for v in job["spec"]["template"]["spec"]["volumes"]])
                self.assertNotIn("BROWSER_NO_SANDBOX", env_dict(container))

    def test_chart_and_manifest_browser_defaults_match_the_code(self):
        import os
        root = os.path.join(os.path.dirname(__file__), "..", "..")
        with open(os.path.join(root, "manifest", "samma-operator.yaml")) as handle:
            manifest = handle.read()
        for name, value in (
            ("SAMMA_BROWSER_CPU_REQUEST", jobspec.DEFAULT_BROWSER_RESOURCES["requests"]["cpu"]),
            ("SAMMA_BROWSER_MEMORY_REQUEST", jobspec.DEFAULT_BROWSER_RESOURCES["requests"]["memory"]),
            ("SAMMA_BROWSER_CPU_LIMIT", jobspec.DEFAULT_BROWSER_RESOURCES["limits"]["cpu"]),
            ("SAMMA_BROWSER_MEMORY_LIMIT", jobspec.DEFAULT_BROWSER_RESOURCES["limits"]["memory"]),
            ("SAMMA_BROWSER_SHM_SIZE", jobspec.DEFAULT_BROWSER_SHM_SIZE),
        ):
            with self.subTest(name=name):
                self.assertIn('- name: %s\n              value: "%s"' % (name, value), manifest)
        with open(os.path.join(root, "helm", "samma-operator", "values.yaml")) as handle:
            values = handle.read()
        self.assertIn("shmSize: %s" % jobspec.DEFAULT_BROWSER_SHM_SIZE, values)

    def test_settings_reach_the_job(self):
        s = settings(namespace="scans", scanner_service_account="runner", scan_deadline_seconds=60, ttl_seconds_after_finished=10, run_as_user=4242, image_pull_policy="IfNotPresent",
                     resources={"requests": {"cpu": "1m", "memory": "1Mi"}, "limits": {"cpu": "2", "memory": "2Gi"}})
        spec, variant = run("tls-scanner")
        job = jobspec.build_job(spec, variant, "www.example.com", ENV, s)
        self.assertEqual(job["metadata"]["namespace"], "scans")
        self.assertNotIn("ownerReferences", job["metadata"])
        pod = job["spec"]["template"]["spec"]
        self.assertEqual(pod["serviceAccountName"], "runner")
        self.assertEqual(pod["securityContext"]["runAsUser"], 4242)
        self.assertEqual(job["spec"]["activeDeadlineSeconds"], 60)
        self.assertEqual(job["spec"]["ttlSecondsAfterFinished"], 10)
        self.assertEqual(pod["containers"][0]["resources"]["limits"]["memory"], "2Gi")
        self.assertEqual(pod["containers"][0]["imagePullPolicy"], "IfNotPresent")

    def test_ingress_labels_are_copied(self):
        spec, variant = run("nikto")
        extra = {jobspec.LABEL_INGRESS_NAMESPACE: "shop", jobspec.LABEL_INGRESS_NAME: "frontend-" + "x" * 70}
        job = jobspec.build_job(spec, variant, "shop.example.com", ENV, self.settings, owner=OWNER, extra_labels=extra)
        labels = job["metadata"]["labels"]
        self.assertEqual(labels[jobspec.LABEL_INGRESS_NAMESPACE], "shop")
        self.assertRegex(labels[jobspec.LABEL_INGRESS_NAME], LABEL_VALUE)
        self.assertLessEqual(len(labels[jobspec.LABEL_INGRESS_NAME]), 63)


class ClassicScannerTests(unittest.TestCase):
    def test_nmap_variants_have_their_commands_and_no_raw_sockets_by_default(self):
        runs, _ = jobspec.resolve_runs(["nmap"])
        for spec, variant in runs:
            job = jobspec.build_job(spec, variant, "www.example.com", ENV, settings(), owner=OWNER)
            container = container_of(job)
            with self.subTest(variant=variant.name):
                self.assertEqual(container["command"], ["python3", "/code/nmap_{0}.py".format({"port": "portscanner", "http": "httprecon", "tls": "tlscipher"}[variant.name])])
                self.assertEqual(container["securityContext"]["capabilities"], {"drop": ["ALL"]})
                self.assertEqual(env_dict(container)["NMAP_UNPRIVILEGED"], "1")
                self.assertNotIn("NMAP_PRIVILEGED", env_dict(container))
                self.assertEqual(env_dict(container)["SAMMA_IO_SCANNER"], "nmap")
                self.assertEqual(job["metadata"]["name"], "nmap-{0}-{1}".format(variant.name, jobspec.target_hash("www.example.com")))
                # Kept only for raw-sockets mode (samma-io/nmap#6); the
                # default mode needs no sudo with the ghcr.io image.
                self.assertIs(container["securityContext"]["allowPrivilegeEscalation"], True)

    def test_nmap_raw_sockets_toggle(self):
        spec, variant = run("nmap", "port")
        job = jobspec.build_job(spec, variant, "www.example.com", ENV, settings(nmap_raw_sockets=True), owner=OWNER)
        container = container_of(job)
        self.assertEqual(container["securityContext"]["capabilities"], {"drop": ["ALL"], "add": ["NET_RAW"]})
        self.assertEqual(env_dict(container)["NMAP_PRIVILEGED"], "1")
        self.assertNotIn("NMAP_UNPRIVILEGED", env_dict(container))
        # Only nmap gets the capability.
        spec, variant = run("port-scanner")
        other = container_of(jobspec.build_job(spec, variant, "www.example.com", ENV, settings(nmap_raw_sockets=True)))
        self.assertEqual(other["securityContext"]["capabilities"], {"drop": ["ALL"]})
        self.assertNotIn("NMAP_PRIVILEGED", env_dict(other))

    def test_tsunami_args_follow_the_target_kind(self):
        spec, variant = run("tsunami")
        expected_tail = ["--scan-results-local-output-format=JSON", "--scan-results-local-output-filename=/out/tsunami-output.json"]
        for target, flag in (("www.example.com", "--hostname-target=www.example.com"), ("203.0.113.9", "--ip-v4-target=203.0.113.9"), ("2001:db8::1", "--ip-v6-target=2001:db8::1")):
            with self.subTest(target=target):
                container = container_of(jobspec.build_job(spec, variant, target, ENV, settings()))
                self.assertEqual(container["args"], [flag] + expected_tail)
                self.assertIs(container["securityContext"]["allowPrivilegeEscalation"], False)

    def test_base_keeps_its_filebeat_sidecar(self):
        spec, variant = run("base")
        job = jobspec.build_job(spec, variant, "www.example.com", ENV, settings())
        pod = job["spec"]["template"]["spec"]
        self.assertEqual([c["name"] for c in pod["containers"]], ["base", "filebeat"])
        self.assertEqual(env_dict(pod["containers"][0])["PARSER"], "base")
        self.assertEqual([v["name"] for v in pod["volumes"]], ["out", "tmp", "filebeat", "liveness", "filebeat-data"])
        self.assertEqual(pod["volumes"][3]["configMap"], {"name": "live", "defaultMode": 0o777})
        self.assertIs(pod["containers"][1]["securityContext"]["readOnlyRootFilesystem"], True)
        json.dumps(job)

    def test_nikto_env_matches_the_old_template(self):
        spec, variant = run("nikto")
        container = container_of(jobspec.build_job(spec, variant, "www.example.com", {"SAMMA_IO_TAGS": "['a']", "NATS_URL": "x"}, settings()))
        self.assertEqual(container["name"], "nikto")
        self.assertEqual(container["image"], "ghcr.io/samma-io/nikto:sha-362c174")
        self.assertEqual([e["name"] for e in container["env"]], ["TARGET", "SAMMA_IO_SCANNER", "SAMMA_IO_TAGS", "NATS_URL"])

    def test_nikto_runs_without_privilege_escalation(self):
        spec, variant = run("nikto")
        self.assertIs(spec.sudo, False)
        container = container_of(jobspec.build_job(spec, variant, "www.example.com", ENV, settings(nmap_raw_sockets=True)))
        self.assertIs(container["securityContext"]["allowPrivilegeEscalation"], False)
        self.assertEqual(container["securityContext"]["capabilities"], {"drop": ["ALL"]})


class BuildCronJobTests(unittest.TestCase):
    def setUp(self):
        self.spec, self.variant = run("tls-scanner")
        self.cron = jobspec.build_cronjob(self.spec, self.variant, "www.example.com", ENV, settings(), "none", owner=OWNER, scanner_name="my-scanner")

    def test_shape(self):
        cron = self.cron
        self.assertEqual(cron["apiVersion"], "batch/v1")
        self.assertEqual(cron["kind"], "CronJob")
        self.assertEqual(cron["metadata"]["name"], "tls-scanner-" + jobspec.target_hash("www.example.com"))
        self.assertEqual(cron["metadata"]["ownerReferences"], [OWNER])
        spec = cron["spec"]
        self.assertEqual(spec["concurrencyPolicy"], "Forbid")
        self.assertEqual(spec["successfulJobsHistoryLimit"], 1)
        self.assertEqual(spec["failedJobsHistoryLimit"], 1)
        self.assertEqual(spec["startingDeadlineSeconds"], 600)
        self.assertEqual(spec["schedule"], jobspec.cron_schedule("none", "www.example.com", minute_key=cron["metadata"]["name"]))
        self.assertEqual(spec["jobTemplate"]["metadata"]["labels"], cron["metadata"]["labels"])
        self.assertEqual(spec["jobTemplate"]["spec"]["backoffLimit"], 1)
        self.assertEqual(spec["jobTemplate"]["spec"]["template"]["spec"]["containers"][0]["name"], "tls-scanner")
        json.dumps(cron)

    def test_spec_hash_tracks_changes(self):
        digest = self.cron["metadata"]["annotations"][jobspec.ANNOTATION_SPEC_HASH]
        self.assertRegex(digest, r"^[0-9a-f]{16}$")
        same = jobspec.build_cronjob(self.spec, self.variant, "www.example.com", ENV, settings(), "none", owner=OWNER, scanner_name="my-scanner")
        self.assertEqual(same["metadata"]["annotations"][jobspec.ANNOTATION_SPEC_HASH], digest)
        other_schedule = jobspec.build_cronjob(self.spec, self.variant, "www.example.com", ENV, settings(), "0 3 * * 1", owner=OWNER)
        self.assertNotEqual(other_schedule["metadata"]["annotations"][jobspec.ANNOTATION_SPEC_HASH], digest)
        other_env = jobspec.build_cronjob(self.spec, self.variant, "www.example.com", {"SAMMA_IO_ID": "2"}, settings(), "none", owner=OWNER)
        self.assertNotEqual(other_env["metadata"]["annotations"][jobspec.ANNOTATION_SPEC_HASH], digest)

    def test_user_schedule_is_kept(self):
        cron = jobspec.build_cronjob(self.spec, self.variant, "www.example.com", ENV, settings(), "0 3 * * 1")
        self.assertEqual(cron["spec"]["schedule"], "0 3 * * 1")

    def test_scheduled_jobs_wait_for_the_queue_when_there_is_a_limit(self):
        # With a limit the CronJob's Jobs start suspended and the operator's
        # queue resumes them in a free slot.
        self.assertIs(self.cron["spec"]["jobTemplate"]["spec"]["suspend"], True)
        limited = jobspec.build_cronjob(self.spec, self.variant, "www.example.com", ENV, settings(max_concurrent_scans=1), "none")
        self.assertIs(limited["spec"]["jobTemplate"]["spec"]["suspend"], True)
        unlimited = jobspec.build_cronjob(self.spec, self.variant, "www.example.com", ENV, settings(max_concurrent_scans=0), "none")
        self.assertNotIn("suspend", unlimited["spec"]["jobTemplate"]["spec"])
        # Turning the limit on or off recreates the CronJobs.
        self.assertNotEqual(
            unlimited["metadata"]["annotations"][jobspec.ANNOTATION_SPEC_HASH],
            limited["metadata"]["annotations"][jobspec.ANNOTATION_SPEC_HASH],
        )
        # The first scan is the queue's own Job and is never suspended.
        first = jobspec.build_job(self.spec, self.variant, "www.example.com", ENV, settings(), owner=OWNER, scanner_name="my-scanner")
        self.assertNotIn("suspend", first["spec"])


class SuspendedJobTests(unittest.TestCase):
    def test_job_suspended(self):
        self.assertTrue(jobspec.job_suspended({"suspend": True}))
        for spec in ({"suspend": False}, {}, None):
            with self.subTest(spec=spec):
                self.assertFalse(jobspec.job_suspended(spec))

    def test_jobs_to_resume_oldest_first_up_to_free(self):
        jobs = [
            {"name": "c", "created": "2026-11-05T00:03:00+00:00", "suspended": True, "finished": False},
            {"name": "a", "created": "2026-11-05T00:01:00+00:00", "suspended": True, "finished": False},
            {"name": "done", "created": "2026-11-05T00:00:00+00:00", "suspended": True, "finished": True},
            {"name": "running", "created": "2026-11-05T00:00:00+00:00", "suspended": False, "finished": False},
            {"name": "b", "created": "2026-11-05T00:02:00+00:00", "suspended": True, "finished": False},
        ]
        self.assertEqual(jobspec.jobs_to_resume(jobs, 2), ["a", "b"])
        self.assertEqual(jobspec.jobs_to_resume(jobs, 0), [])
        self.assertEqual(jobspec.jobs_to_resume(jobs, -1), [])
        self.assertEqual(jobspec.jobs_to_resume(jobs, None), ["a", "b", "c"])
        self.assertEqual(jobspec.jobs_to_resume([], 3), [])


class HelperTests(unittest.TestCase):
    def test_owner_reference(self):
        ref = jobspec.owner_reference("samma.io/v1", "Scanner", "n", "u")
        self.assertEqual(ref, {"apiVersion": "samma.io/v1", "kind": "Scanner", "name": "n", "uid": "u", "controller": True, "blockOwnerDeletion": False})
        self.assertIs(jobspec.owner_reference("v1", "X", "n", "u", controller=False)["controller"], False)

    def test_job_finished(self):
        self.assertFalse(jobspec.job_finished(None))
        self.assertFalse(jobspec.job_finished({}))
        self.assertFalse(jobspec.job_finished({"active": 1, "conditions": None}))
        self.assertTrue(jobspec.job_finished({"conditions": [{"type": "Complete", "status": "True"}]}))
        self.assertTrue(jobspec.job_finished({"conditions": [{"type": "Failed", "status": "True"}]}))
        self.assertFalse(jobspec.job_finished({"conditions": [{"type": "Failed", "status": "False"}]}))
        self.assertTrue(jobspec.job_finished({"completion_time": "2026-10-24T00:00:00Z"}))
        self.assertTrue(jobspec.job_finished({"completionTime": "2026-10-24T00:00:00Z"}))

    def test_no_template_files_remain(self):
        scanners_dir = os.path.join(CODE_DIR, "scanners")
        self.assertEqual(sorted(os.listdir(scanners_dir)), ["core"])
        self.assertFalse(os.path.exists(os.path.join(CODE_DIR, "deployJob.py")))
        self.assertFalse(os.path.exists(os.path.join(CODE_DIR, "deploycron.py")))
        with open(os.path.join(OPERATOR_DIR, "requirements.txt")) as handle:
            self.assertNotIn("jinja", handle.read().lower())


if __name__ == "__main__":
    unittest.main()
