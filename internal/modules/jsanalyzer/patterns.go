package jsanalyzer

import "regexp"

type pattern struct {
	name   string
	re     *regexp.Regexp
	group  int
	redact bool
}

// ── Core Patterns (original) ──────────────────────────────────────────────────

var patterns = []pattern{
	// ── Cloud Credentials ─────────────────────────────────────────────────────
	{name: "aws_access_key", re: regexp.MustCompile(`\b(AKIA[0-9A-Z]{16})\b`), group: 1},
	{name: "aws_secret_key", re: regexp.MustCompile(`(?i)aws[_\-\.]?secret[_\-\.]?(?:access[_\-\.]?)?key["'\s]*[=:]["'\s]*([A-Za-z0-9/+=]{40})\b`), group: 1},
	{name: "aws_session_token", re: regexp.MustCompile(`(?i)aws[_\-\.]?session[_\-\.]?token["'\s]*[=:]["'\s]*([A-Za-z0-9/+=]{100,})`), group: 1, redact: true},
	{name: "aws_mws_key", re: regexp.MustCompile(`amzn\.mws\.[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`), group: 0},
	{name: "s3_bucket", re: regexp.MustCompile(`(?i)([a-z0-9][a-z0-9\-]{1,61}[a-z0-9])\.s3(?:\.[a-z0-9\-]+)?\.amazonaws\.com`), group: 1},
	{name: "s3_url", re: regexp.MustCompile(`s3\.amazonaws\.com[/]+|[a-zA-Z0-9_-]*\.s3\.amazonaws\.com`), group: 0},
	{name: "gcs_bucket", re: regexp.MustCompile(`(?i)storage\.googleapis\.com/([a-z0-9_\-\.]+)`), group: 1},

	// ── Google ────────────────────────────────────────────────────────────────
	{name: "google_api_key", re: regexp.MustCompile(`\b(AIza[0-9A-Za-z\-_]{35})\b`), group: 1},
	{name: "google_oauth", re: regexp.MustCompile(`\b([0-9]+-[0-9A-Za-z_]{32}\.apps\.googleusercontent\.com)\b`), group: 1},
	{name: "google_recaptcha", re: regexp.MustCompile(`\b(6L[0-9A-Za-z\-_]{38})\b`), group: 1},
	{name: "google_oauth_token", re: regexp.MustCompile(`ya29\.[0-9A-Za-z\-_]+`), group: 0},
	{name: "firebase_url", re: regexp.MustCompile(`\b(https://[a-z0-9\-]+\.firebaseio\.com)\b`), group: 1},

	// ── GitHub ────────────────────────────────────────────────────────────────
	{name: "github_token", re: regexp.MustCompile(`\b(gh[pousr]_[A-Za-z0-9]{36,255})\b`), group: 1},
	{name: "github_token_classic", re: regexp.MustCompile(`\b(ghp_[A-Za-z0-9]{36})\b`), group: 1},
	{name: "github_url_cred", re: regexp.MustCompile(`[a-zA-Z0-9_-]*:[a-zA-Z0-9_\-]+@github\.com`), group: 0},

	// ── Stripe ────────────────────────────────────────────────────────────────
	{name: "stripe_live_key", re: regexp.MustCompile(`\b(sk_live_[0-9a-zA-Z]{24,})\b`), group: 1},
	{name: "stripe_publishable_key", re: regexp.MustCompile(`\b(pk_live_[0-9a-zA-Z]{24,})\b`), group: 1},
	{name: "stripe_restricted_key", re: regexp.MustCompile(`\b(rk_live_[0-9a-zA-Z]{24})\b`), group: 1},

	// ── Twilio ────────────────────────────────────────────────────────────────
	{name: "twilio_account_sid", re: regexp.MustCompile(`\b(AC[a-zA-Z0-9]{32})\b`), group: 1},
	{name: "twilio_app_sid", re: regexp.MustCompile(`\b(AP[a-zA-Z0-9_\-]{32})\b`), group: 1},
	{name: "twilio_api_key", re: regexp.MustCompile(`\b(SK[0-9a-fA-F]{32})\b`), group: 1},
	{name: "twilio_auth_token", re: regexp.MustCompile(`(?i)twilio.*?auth.*?token["'\s]*[=:]["'\s]*([a-f0-9]{32})\b`), group: 1},

	// ── Slack ─────────────────────────────────────────────────────────────────
	{name: "slack_token", re: regexp.MustCompile(`\b(xox[baprs]-[0-9A-Za-z\-]{10,})\b`), group: 1},
	{name: "slack_webhook", re: regexp.MustCompile(`(https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+)`), group: 1},

	// ── Social Media / Other Services ─────────────────────────────────────────
	{name: "facebook_token", re: regexp.MustCompile(`EAACEdEose0cBA[0-9A-Za-z]+`), group: 0},
	{name: "facebook_secret", re: regexp.MustCompile(`(?i)[f|F][a|A][c|C][e|E][b|B][o|O][o|O][k|K].{0,30}['\"\s][0-9a-f]{32}['\"\s]`), group: 0},
	{name: "twitter_secret", re: regexp.MustCompile(`(?i)[t|T][w|W][i|I][t|T][t|T][e|E][r|R].{0,30}['\"\s][0-9a-zA-Z]{35,44}['\"\s]`), group: 0},
	{name: "heroku_api_key", re: regexp.MustCompile(`(?i)[h|H][e|E][r|R][o|O][k|K][u|U].{0,30}[0-9A-F]{8}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{12}`), group: 0},
	{name: "mailchimp_api_key", re: regexp.MustCompile(`[0-9a-f]{32}-us[0-9]{1,2}`), group: 0},
	{name: "mailgun_key", re: regexp.MustCompile(`key-[0-9a-zA-Z]{32}`), group: 0},

	// ── Payment / Financial ───────────────────────────────────────────────────
	{name: "square_secret", re: regexp.MustCompile(`sq0csp-[0-9A-Za-z\-_]{43}`), group: 0},
	{name: "square_oauth", re: regexp.MustCompile(`sqOatp-[0-9A-Za-z\-_]{22}`), group: 0},
	{name: "braintree_access", re: regexp.MustCompile(`access_token\$production\$[0-9a-z]{16}\$[0-9a-f]{32}`), group: 0},

	// ── Private Keys ─────────────────────────────────────────────────────────
	{name: "rsa_private_key", re: regexp.MustCompile(`-----BEGIN (?:RSA |EC )?PRIVATE KEY-----`), group: 0},
	{name: "pgp_private_key", re: regexp.MustCompile(`-----BEGIN PGP PRIVATE KEY BLOCK-----`), group: 0},

	// ── JWT / Auth ────────────────────────────────────────────────────────────
	{name: "jwt", re: regexp.MustCompile(`eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+`), group: 0, redact: true},
	{name: "basic_auth", re: regexp.MustCompile(`Basic [A-Za-z0-9+/]{15,}`), group: 0, redact: true},

	// ── Database ──────────────────────────────────────────────────────────────
	{name: "db_connection_string", re: regexp.MustCompile(`(?i)((?:mysql|postgres|postgresql|mongodb|redis|mssql|oracle):\/\/[^\s"'<>]+)`), group: 1, redact: true},

	// ── Generic Credentials ───────────────────────────────────────────────────
	{name: "generic_api_key", re: regexp.MustCompile(`(?i)(?:api[_\-\.]?key|apikey|api[_\-\.]?secret|app[_\-\.]?key|app[_\-\.]?secret)["'\s]*[=:]["'\s]*([A-Za-z0-9\-_.]{16,64})`), group: 1},
	{name: "generic_secret", re: regexp.MustCompile(`(?i)(?:secret[_\-\.]?key|client[_\-\.]?secret|consumer[_\-\.]?secret)["'\s]*[=:]["'\s]*([A-Za-z0-9\-_.]{16,64})`), group: 1},
	{name: "generic_token", re: regexp.MustCompile(`(?i)(?:access[_\-\.]?token|auth[_\-\.]?token|bearer[_\-\.]?token)["'\s]*[=:]["'\s]*([A-Za-z0-9\-_.]{16,256})`), group: 1, redact: true},
	{name: "hardcoded_password", re: regexp.MustCompile(`(?i)(?:password|passwd|pwd|pass)["'\s]*[=:]["'\s]+([^\s"']{8,64})`), group: 1, redact: true},
	{name: "internal_ip", re: regexp.MustCompile(`\b(10\.\d{1,3}\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|localhost|127\.0\.0\.1)\b`), group: 1},

	// ── Mantra Credential Variables ───────────────────────────────────────────
	{name: "mantra_credential", re: regexp.MustCompile("(?i)(?:var|let|const)\\s+(?:[a-z_$][a-z0-9_$]*\\.)?(?:password|secret|token|key|credential|auth|apikey|api_key|access_key)\\s*=\\s*[\"'`]([^\"'`\\s]{6,})[\"'`]"), group: 1, redact: true},
	{name: "mantra_object_key", re: regexp.MustCompile(`(?i)["'](?:password|secret|token|api[_\-]?key|access[_\-]?key|client[_\-]?secret|auth[_\-]?token)["']\s*:\s*["']([^"']{6,})["']`), group: 1, redact: true},
	{name: "mantra_env_assign", re: regexp.MustCompile("(?i)process\\.env\\.([A-Z_]{4,}(?:KEY|SECRET|TOKEN|PASSWORD|AUTH|CREDENTIAL))\\s*[||??=]+\\s*[\"'`]([^\"'`\\s]{6,})[\"'`]"), group: 2, redact: true},

	// ── Cognito / React / Amplify ─────────────────────────────────────────────
	{name: "cognito_identity", re: regexp.MustCompile(`COGNITO_IDENTITY[A-Z0-9_]*:\s*"[^"]+"`), group: 0},
	{name: "react_app_secret", re: regexp.MustCompile(`REACT_APP_[A-Z_]+:\s*"([^"]+)"`), group: 1},
	{name: "amplify_cognito", re: regexp.MustCompile(`com\.amplify\.Cognito\.[a-z0-9-]+\.([a-zA-Z0-9]+)\.identityId`), group: 0},

	// ── Endpoint / URL Discovery ──────────────────────────────────────────────
	{name: "endpoint", re: regexp.MustCompile("(?i)[\"'`](/(?:api|v[0-9]+|graphql|rest|internal|admin|user|auth|_)[a-zA-Z0-9/_\\-\\.?=&%#]*)[\"'`]"), group: 1},
	{name: "external_url", re: regexp.MustCompile(`https?://([a-zA-Z0-9\-]+\.)+[a-zA-Z]{2,}(?:/[^\s"'<>]*)?`), group: 0},

	// ── DOM Sinks (XSS / Code Injection Vectors) ──────────────────────────────
	{name: "dom_sink_innerhtml", re: regexp.MustCompile(`\.innerHTML\s*[=+]`), group: 0},
	{name: "dom_sink_outerhtml", re: regexp.MustCompile(`\.outerHTML\s*[=+]`), group: 0},
	{name: "dom_sink_document_write", re: regexp.MustCompile(`document\.write(?:ln)?\s*\(`), group: 0},
	{name: "dom_sink_eval", re: regexp.MustCompile(`\beval\s*\(`), group: 0},
	{name: "dom_sink_settimeout_str", re: regexp.MustCompile(`setTimeout\s*\(\s*["'` + "`]"), group: 0},
	{name: "dom_sink_setinterval_str", re: regexp.MustCompile(`setInterval\s*\(\s*["'` + "`]"), group: 0},
	{name: "dom_sink_location", re: regexp.MustCompile(`(?:window\.)?location(?:\.href)?\s*=`), group: 0},
	{name: "dom_sink_src_assign", re: regexp.MustCompile(`\.(?:src|href|action)\s*=\s*[^=]`), group: 0},
	{name: "dom_sink_postmessage", re: regexp.MustCompile(`\.postMessage\s*\(`), group: 0},
	{name: "dom_sink_insert_adjacent", re: regexp.MustCompile(`\.insertAdjacentHTML\s*\(`), group: 0},

	// ── Cloud Config Detection ────────────────────────────────────────────────
	{name: "firebase_config", re: regexp.MustCompile(`(?i)(?:apiKey|authDomain|databaseURL|projectId|storageBucket|messagingSenderId|appId|measurementId)\s*:\s*["']([^"']+)["']`), group: 1},
	{name: "aws_cognito_pool", re: regexp.MustCompile(`(?i)(?:userPoolId|userPoolWebClientId|identityPoolId)\s*:\s*["']([a-z0-9\-_:]+)["']`), group: 1},
	{name: "azure_key", re: regexp.MustCompile(`(?i)(?:azure|AZURE)[_\-]?(?:key|secret|token|connection)[_\-]?(?:string)?\s*[=:]\s*["']([^"']+)["']`), group: 1, redact: true},

	// ── Debug / Dev Flags ─────────────────────────────────────────────────────
	{name: "debug_flag", re: regexp.MustCompile(`(?i)(?:debug|DEBUG|isDebug|debugMode|devMode|isDev|testMode|isTest)\s*[=:]\s*(?:true|1|"true"|'true')`), group: 0},
	{name: "dev_endpoint", re: regexp.MustCompile(`(?i)(?:localhost|127\.0\.0\.1|0\.0\.0\.0):\d{2,5}`), group: 0},
	{name: "staging_url", re: regexp.MustCompile(`(?i)https?://(?:staging|stg|dev|test|sandbox|uat|preprod|qa)\.[a-zA-Z0-9\-]+\.[a-zA-Z]{2,}`), group: 0},

	// ── Prototype Pollution ───────────────────────────────────────────────────
	{name: "proto_pollution___proto__", re: regexp.MustCompile(`\[['"]?__proto__['"]?\]`), group: 0},
	{name: "proto_pollution_constructor", re: regexp.MustCompile(`\[['"]?constructor['"]?\]\s*\[['"]?prototype['"]?\]`), group: 0},
	{name: "proto_pollution_merge", re: regexp.MustCompile(`(?i)(?:merge|extend|assign|defaults)\s*\([^)]*__proto__`), group: 0},
	{name: "proto_pollution_set", re: regexp.MustCompile(`Object\.setPrototypeOf\s*\(`), group: 0},

	// ── GraphQL ───────────────────────────────────────────────────────────────
	{name: "graphql_endpoint", re: regexp.MustCompile(`(?i)[\"'\` + "`" + `](/(?:graphql|gql|api/graphql|graphiql|playground)[\"'\` + "`" + `\s?])`), group: 1},
	{name: "graphql_introspection", re: regexp.MustCompile(`(?i)(?:__schema|__types|__typename|IntrospectionQuery)`), group: 0},
	{name: "graphql_mutation", re: regexp.MustCompile(`(?i)mutation\s+\w+\s*\{`), group: 0},

	// ── Dangerous postMessage ─────────────────────────────────────────────────
	{name: "postmessage_wildcard", re: regexp.MustCompile(`\.postMessage\s*\([^,]+,\s*['"]\*['"]\s*\)`), group: 0},
	{name: "postmessage_no_origin_check", re: regexp.MustCompile(`addEventListener\s*\(\s*['"]message['"]\s*,`), group: 0},

	// ── localStorage / sessionStorage with sensitive keys ─────────────────────
	{name: "localstorage_sensitive", re: regexp.MustCompile(`(?i)localStorage\.(?:set|get)Item\s*\(\s*['"](?:token|auth|password|secret|key|session|user|jwt|refresh)['"]\s*`), group: 0},
	{name: "sessionstorage_sensitive", re: regexp.MustCompile(`(?i)sessionStorage\.(?:set|get)Item\s*\(\s*['"](?:token|auth|password|secret|key|session|user|jwt|refresh)['"]\s*`), group: 0},

	// ── Insecure Crypto / Weak Algorithms ────────────────────────────────────
	{name: "weak_crypto_md5", re: regexp.MustCompile(`(?i)(?:md5|MD5)\s*\(`), group: 0},
	{name: "weak_crypto_sha1", re: regexp.MustCompile(`(?i)(?:sha1|SHA1)\s*\(`), group: 0},
	{name: "insecure_random", re: regexp.MustCompile(`Math\.random\s*\(\s*\)`), group: 0},

	// ── SSTI / Template engine detection ─────────────────────────────────────
	{name: "template_engine_handlebars", re: regexp.MustCompile(`(?i)(?:Handlebars|handlebars)\.compile\s*\(`), group: 0},
	{name: "template_engine_nunjucks", re: regexp.MustCompile(`(?i)nunjucks\.(?:render|renderString)\s*\(`), group: 0},
	{name: "template_engine_ejs", re: regexp.MustCompile(`(?i)ejs\.(?:render|renderFile)\s*\(`), group: 0},
	{name: "template_user_input_concat", re: regexp.MustCompile(`(?i)(?:template|render|compile)\s*\([^)]*\+[^)]*(?:req|param|query|body|input|user)`), group: 0},

	// ── CORS / Fetch credentials ──────────────────────────────────────────────
	{name: "fetch_credentials_include", re: regexp.MustCompile(`credentials\s*:\s*['"]include['"]`), group: 0},
	{name: "xmlhttprequest_withcredentials", re: regexp.MustCompile(`withCredentials\s*=\s*true`), group: 0},

	// ── Open Redirect sinks ───────────────────────────────────────────────────
	{name: "open_redirect_sink", re: regexp.MustCompile(`(?i)(?:window\.)?location(?:\.href)?\s*=\s*[^'"\s][^;]*(?:param|query|url|redirect|return)`), group: 0},
}

// ── Mantra Extended Patterns (env-variable credential matchers) ───────────────
// These catch service-specific credential assignments common in config files, CI/CD, and JS bundles.

func init() {
	// Massive list of service-specific credential patterns from Mantra scanner.
	// Each matches patterns like: SERVICE_KEY = "value" or "service_key": "value"
	mantraKeys := []string{
		// Infrastructure & Cloud
		"aws_access_key_id", "aws_secret_access_key", "aws_secret_key", "aws_key", "aws_secret", "aws_access",
		"aws_config_secretaccesskey", "aws_config_accesskeyid", "aws_ses_secret_access_key", "aws_ses_access_key_id",
		"awssecretkey", "awsaccesskeyid", "awscn_access_key_id", "awscn_secret_access_key",
		// GCP
		"gcloud_service_key", "gcloud_project", "gcloud_bucket", "gcs_bucket",
		"google_private_key", "google_client_secret", "google_client_id", "google_client_email",
		"google_maps_api_key", "google_account_type",
		// Azure
		"azure_secret", "azure_storage_key", "azure_connection_string",
		// DigitalOcean
		"digitalocean_access_token", "digitalocean_ssh_key_ids", "digitalocean_ssh_key_body",
		// Heroku
		"heroku_api_key", "heroku_token", "heroku_email",
		// Docker
		"docker_password", "docker_pass", "docker_key", "docker_token", "docker_hub_password",
		"dockerhub_password", "dockerhubpassword", "docker_passwd",
		// Kubernetes
		"kubeconfig", "kubecfg_s3_path",
		// CI/CD
		"travis_token", "travis_api_token", "travis_com_token", "travis_e2e_token",
		"travis_gh_token", "travis_access_token", "travis_branch", "travis_pull_request",
		"ci_deploy_password", "ci_user_token",
		"codecov_token", "codeclimate_repo_token", "codacy_project_token",
		"coveralls_token", "coveralls_repo_token", "coveralls_api_token",
		"circle_token", "circleci_token",
		// GitHub / Git
		"github_token", "github_tokens", "github_key", "github_password", "github_pwd",
		"github_oauth_token", "github_oauth", "github_auth_token", "github_auth",
		"github_api_key", "github_api_token", "github_access_token", "github_release_token",
		"github_deployment_token", "github_client_secret",
		"gh_token", "gh_api_key", "gh_oauth_token", "gh_email",
		"git_token", "git_email", "git_name",
		"gitlab_user_email",
		// NPM / Package Managers
		"npm_token", "npm_secret_key", "npm_password", "npm_email", "npm_auth_token",
		"npm_api_key", "npm_api_token",
		"nuget_key", "nuget_apikey", "nuget_api_key",
		"rubygems_auth_token",
		"cargo_token",
		"pypi_passowrd",
		"cocoapods_trunk_token", "cocoapods_trunk_email",
		// Database
		"db_password", "db_username", "db_user", "db_host", "db_database", "db_connection",
		"database_password", "database_user", "database_username", "database_host",
		"database_name", "database_port",
		"mysql_password", "mysql_username", "mysql_user", "mysql_root_password",
		"mysql_hostname", "mysql_database",
		"postgres_env_postgres_password", "postgres_env_postgres_db",
		"postgresql_pass", "postgresql_db",
		"mongodb_uri", "mongo_password",
		"redis_password", "redis_url",
		// Email / SMTP
		"sendgrid_api_key", "sendgrid_key", "sendgrid_password", "sendgrid_user", "sendgrid_username",
		"mailgun_api_key", "mailgun_apikey", "mailgun_password", "mailgun_secret_api_key",
		"mailchimp_api_key", "mailchimp_key",
		"mandrill_api_key",
		"mailer_password", "mail_password",
		"spring_mail_password",
		// Payments
		"stripe_public", "stripe_private", "strip_secret_key", "strip_publishable_key",
		"paypal_client_secret",
		"braintree_access_token",
		"square_reader_sdk_repository_password",
		// Messaging / Communication
		"twilio_token", "twilio_sid", "twilio_api_key", "twilio_api_secret",
		"twilio_configuration_sid", "twilio_chat_account_api_service",
		"slack_token", "slack_webhook",
		// Monitoring / Analytics
		"sentry_auth_token", "sentry_key", "sentry_secret", "sentry_endpoint",
		"datadog_api_key", "datadog_app_key",
		"new_relic_beta_token",
		"segment_api_key",
		"mixpanel_token",
		// CMS / Services
		"contentful_access_token", "contentful_management_api_access_token",
		"firebase_token", "firebase_key", "firebase_api_token", "firebase_api_json",
		"algolia_api_key", "algolia_admin_key_1", "algolia_admin_key_2", "algolia_search_key",
		// Security
		"snyk_token", "snyk_api_token",
		"sonar_token", "sonar_project_key",
		"censys_secret",
		"virustotal_apikey",
		// CDN / Hosting
		"cloudflare_api_key", "cloudflare_auth_key", "cloudflare_auth_email", "cloudflare_email",
		"netlify_api_key",
		"surge_token", "surge_login",
		// Auth
		"auth_token", "auth0_client_secret", "auth0_api_clientsecret",
		"oauth_token",
		"jwt_secret",
		"okta_client_token", "okta_oauth2_client_secret",
		// Misc Services
		"mapbox_access_token", "mapbox_api_token",
		"spotify_api_client_secret", "spotify_api_access_token",
		"flickr_api_key", "flickr_api_secret",
		"consumer_key", "consumer_secret", "consumerkey",
		"client_secret",
		"access_token", "access_secret", "access_key_secret",
		"secret_key_base", "secretkey", "secretaccesskey",
		"refresh_token",
		"publish_key", "publish_secret",
		"private_signing_password",
		// Encryption / Signing
		"gpg_passphrase", "gpg_private_key", "gpg_secret_keys",
		"signing_key", "signing_key_password", "signing_key_secret",
		"encryption_password",
		"certificate_password",
		"keystore_pass",
	}

	for _, key := range mantraKeys {
		pat := `(?i)["']?` + escapeForRegex(key) + `["']?\s*[=:]\s*["']?[\w\-\.\/\+\=]{6,}["']?`
		re, err := regexp.Compile(pat)
		if err != nil {
			continue
		}
		patterns = append(patterns, pattern{
			name:   "mantra_" + key,
			re:     re,
			group:  0,
			redact: true,
		})
	}
}

// escapeForRegex escapes special regex characters in a string, keeping _ and - as literals.
func escapeForRegex(s string) string {
	special := `.+*?^$()[]{}|\`
	var out []byte
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '_' || c == '-' {
			out = append(out, '[', '_', '-', ']')
		} else {
			for _, sc := range special {
				if c == byte(sc) {
					out = append(out, '\\')
					break
				}
			}
			out = append(out, c)
		}
	}
	return string(out)
}

// sensitivePatternNames is the set of pattern names that are considered secrets/credentials.
var sensitivePatternNames = map[string]bool{
	"aws_access_key": true, "aws_secret_key": true, "aws_session_token": true,
	"aws_mws_key": true, "s3_bucket": true, "s3_url": true,
	"google_api_key": true, "google_oauth": true, "google_recaptcha": true, "google_oauth_token": true,
	"firebase_url": true, "firebase_config": true,
	"github_token": true, "github_token_classic": true, "github_url_cred": true,
	"stripe_live_key": true, "stripe_publishable_key": true, "stripe_restricted_key": true,
	"twilio_account_sid": true, "twilio_app_sid": true, "twilio_api_key": true, "twilio_auth_token": true,
	"slack_token": true, "slack_webhook": true,
	"facebook_token": true, "facebook_secret": true, "twitter_secret": true,
	"heroku_api_key": true, "mailchimp_api_key": true, "mailgun_key": true,
	"square_secret": true, "square_oauth": true, "braintree_access": true,
	"generic_api_key": true, "generic_secret": true, "generic_token": true,
	"hardcoded_password": true, "rsa_private_key": true, "pgp_private_key": true,
	"jwt": true, "basic_auth": true, "db_connection_string": true,
	"mantra_credential": true, "mantra_object_key": true, "mantra_env_assign": true,
	"cognito_identity": true, "react_app_secret": true, "amplify_cognito": true,
	"aws_cognito_pool": true, "azure_key": true,
	"shannon_secret": true,
}

// init registers all mantra_* pattern names as sensitive
func init() {
	for i := range patterns {
		if len(patterns[i].name) > 7 && patterns[i].name[:7] == "mantra_" {
			sensitivePatternNames[patterns[i].name] = true
		}
	}
}
