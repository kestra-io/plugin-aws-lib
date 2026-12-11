package io.kestra.plugin.aws.shared;

import java.lang.reflect.Proxy;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.time.Duration;
import java.util.Base64;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpServer;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.Execution;
import org.junit.jupiter.api.parallel.ExecutionMode;

import software.amazon.awssdk.auth.credentials.AwsBasicCredentials;
import software.amazon.awssdk.auth.credentials.AwsCredentials;
import software.amazon.awssdk.auth.credentials.AwsCredentialsProvider;
import software.amazon.awssdk.auth.credentials.AwsSessionCredentials;
import software.amazon.awssdk.auth.credentials.DefaultCredentialsProvider;
import software.amazon.awssdk.auth.credentials.StaticCredentialsProvider;
import software.amazon.awssdk.core.exception.SdkClientException;
import software.amazon.awssdk.core.exception.SdkException;
import software.amazon.awssdk.core.sync.RequestBody;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.services.s3.S3AsyncClient;
import software.amazon.awssdk.services.s3.S3Client;
import software.amazon.awssdk.services.sts.StsClient;
import software.amazon.awssdk.services.sts.auth.StsAssumeRoleCredentialsProvider;
import software.amazon.awssdk.services.sts.auth.StsAssumeRoleWithWebIdentityCredentialsProvider;
import software.amazon.awssdk.utils.SdkAutoCloseable;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.greaterThan;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.hasItem;
import static org.hamcrest.Matchers.instanceOf;
import static org.hamcrest.Matchers.nullValue;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;

@Execution(ExecutionMode.SAME_THREAD)
class ConnectionUtilsTest {

    private static AbstractConnection.AwsClientConfig config(
        String accessKeyId,
        String secretKeyId,
        String sessionToken,
        String stsRoleArn
    ) {
        return new AbstractConnection.AwsClientConfig(
            accessKeyId,
            secretKeyId,
            sessionToken,
            stsRoleArn,
            null,
            null,
            null,
            Duration.ofSeconds(900),
            "us-east-1",
            null,
            null,
            null
        );
    }

    private static AbstractConnection.AwsClientConfig webIdentityConfig(String stsRoleArn, String webIdentityToken) {
        return new AbstractConnection.AwsClientConfig(
            null,
            null,
            null,
            stsRoleArn,
            null,
            null,
            null,
            Duration.ofSeconds(900),
            "us-east-1",
            null,
            webIdentityToken
        );
    }

    // --- credentialsProvider selection ---
    @Test
    void credentialsProvider_shouldUseWebIdentityWhenRoleArnAndTokenAreSet() {
        var provider = ConnectionUtils.credentialsProvider(
            webIdentityConfig("arn:aws:iam::123456789012:role/demo", "eyJhbGciOiJSUzI1NiJ9.e30.sig")
        );
        assertThat(provider, instanceOf(StsClientClosingCredentialsProvider.class));
        assertThat(((StsClientClosingCredentialsProvider) provider).delegate(), instanceOf(StsAssumeRoleWithWebIdentityCredentialsProvider.class));
    }

    @Test
    void credentialsProvider_shouldFailWhenTokenIsBlank() {
        var exception = assertThrows(
            IllegalArgumentException.class,
            () -> ConnectionUtils.credentialsProvider(webIdentityConfig("arn:aws:iam::123456789012:role/demo", " "))
        );
        assertThat(exception.getMessage(), containsString("webIdentityToken"));
    }

    @Test
    void stsClientClosingCredentialsProvider_shouldCloseTheStsClient() {
        var closed = new AtomicBoolean();
        var stsClient = (StsClient) Proxy.newProxyInstance(
            StsClient.class.getClassLoader(),
            new Class<?>[]{StsClient.class},
            (proxy, method, args) -> {
                if (method.getName().equals("close")) {
                    closed.set(true);
                }
                return null;
            }
        );

        new StsClientClosingCredentialsProvider(StaticCredentialsProvider.create(AwsBasicCredentials.create("ak", "sk")), stsClient).close();

        assertThat(closed.get(), is(true));
    }

    @Test
    void withStsRoleSessionDuration_shouldKeepTheTokenSupplier() {
        var config = new AbstractConnection.AwsClientConfig(
            null, null, null, "arn:aws:iam::123456789012:role/demo", null, null, null,
            Duration.ofSeconds(900), "us-east-1", null, null, () -> "fresh"
        );

        var copy = config.withStsRoleSessionDuration(Duration.ofHours(1));

        assertThat(copy.stsRoleSessionDuration(), is(Duration.ofHours(1)));
        assertThat(copy.webIdentityTokenSupplier().get(), is("fresh"));
    }

    @Test
    void webIdentityRequest_shouldAskTheSupplierForTheTokenOnEveryRequest() {
        // oidcToken() mints a short-lived token: replaying the first render on the SDK's session refresh would fail.
        var calls = new AtomicInteger();
        var config = new AbstractConnection.AwsClientConfig(
            null, null, null, "arn:aws:iam::123456789012:role/demo", null, null, null,
            Duration.ofSeconds(900), "us-east-1", null, "first", () -> "token-" + calls.incrementAndGet()
        );

        var first = ConnectionUtils.webIdentityRequest(config, "session");
        var second = ConnectionUtils.webIdentityRequest(config, "session");

        assertThat(first.webIdentityToken(), is("token-1"));
        assertThat(second.webIdentityToken(), is("token-2"));
        assertThat(first.roleArn(), is("arn:aws:iam::123456789012:role/demo"));
        assertThat(first.durationSeconds(), is(900));
    }

    @Test
    void webIdentityRequest_shouldReuseTheRenderedTokenWithoutSupplier() {
        var request = ConnectionUtils.webIdentityRequest(webIdentityConfig("arn:aws:iam::123456789012:role/demo", "rendered-once"), "session");

        assertThat(request.webIdentityToken(), is("rendered-once"));
    }

    @Test
    void credentialsProvider_shouldFailWhenTokenIsSetWithoutRoleArn() {
        // Falling back to the worker's own credentials would silently bypass the configured keyless auth.
        var exception = assertThrows(
            IllegalArgumentException.class,
            () -> ConnectionUtils.credentialsProvider(webIdentityConfig(null, "eyJhbGciOiJSUzI1NiJ9.e30.sig"))
        );
        assertThat(exception.getMessage(), containsString("stsRoleArn"));
    }

    @Test
    void credentialsProvider_shouldUseStsAssumeRoleWhenRoleArnIsSet() {
        var provider = ConnectionUtils.credentialsProvider(
            config("ak", "sk", null, "arn:aws:iam::123456789012:role/demo")
        );

        assertThat(provider, instanceOf(StsClientClosingCredentialsProvider.class));
        assertThat(((StsClientClosingCredentialsProvider) provider).delegate(), instanceOf(StsAssumeRoleCredentialsProvider.class));
    }

    @Test
    void credentialsProvider_shouldUseStaticBasicCredentialsWhenKeysAreSet() {
        var provider = ConnectionUtils.credentialsProvider(config("ak", "sk", null, null));

        assertThat(provider, instanceOf(StaticCredentialsProvider.class));
        assertThat(provider.resolveCredentials(), instanceOf(AwsBasicCredentials.class));
    }

    @Test
    void credentialsProvider_shouldUseSessionCredentialsWhenSessionTokenIsSet() {
        var provider = ConnectionUtils.credentialsProvider(config("ak", "sk", "token", null));

        assertThat(provider, instanceOf(StaticCredentialsProvider.class));
        assertThat(provider.resolveCredentials(), instanceOf(AwsSessionCredentials.class));
    }

    @Test
    void credentialsProvider_shouldFallBackToDefaultWhenNothingIsSet() {
        assertThat(
            ConnectionUtils.credentialsProvider(config(null, null, null, null)),
            instanceOf(DefaultCredentialsProvider.class)
        );
    }

    @Test
    void credentialsProvider_shouldFallBackToDefaultWhenOnlyAccessKeyIsSet() {
        assertThat(
            ConnectionUtils.credentialsProvider(config("ak", null, null, null)),
            instanceOf(DefaultCredentialsProvider.class)
        );
    }

    private static final String WEB_IDENTITY_XML = """
        <AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleWithWebIdentityResult><Credentials><AccessKeyId>ASIAWEBIDENTITY</AccessKeyId><SecretAccessKey>web-secret</SecretAccessKey><SessionToken>web-token</SessionToken><Expiration>2099-01-01T00:00:00Z</Expiration></Credentials><SubjectFromWebIdentityToken>subject</SubjectFromWebIdentityToken></AssumeRoleWithWebIdentityResult><ResponseMetadata><RequestId>req</RequestId></ResponseMetadata></AssumeRoleWithWebIdentityResponse>""";

    private static final List<String> HERMETIC_PROPERTIES = List.of(
        "aws.webIdentityTokenFile", "aws.roleArn", "aws.sharedCredentialsFile", "aws.configFile", "aws.disableEc2Metadata",
        "aws.region", "aws.endpointUrlSts", "aws.accessKeyId", "aws.secretAccessKey"
    );

    @FunctionalInterface
    private interface ThrowingRunnable {
        void run() throws Exception;
    }

    // Web identity settings are system properties so they can be restored, env vars cannot be changed from a test.
    // Missing profile files and disabled IMDS keep the machine's own AWS setup out of the chain.
    private static void withWebIdentitySettings(Map<String, String> extra, ThrowingRunnable body) throws Exception {
        var saved = new HashMap<String, String>();
        HERMETIC_PROPERTIES.forEach(key -> saved.put(key, System.getProperty(key)));
        var dir = Files.createTempDirectory("irsa");
        try {
            var tokenFile = dir.resolve("token.jwt");
            Files.writeString(tokenFile, "eyJhbGciOiJSUzI1NiJ9.e30.sig");
            HERMETIC_PROPERTIES.forEach(System::clearProperty);
            System.setProperty("aws.webIdentityTokenFile", tokenFile.toString());
            System.setProperty("aws.roleArn", "arn:aws:iam::123456789012:role/irsa");
            System.setProperty("aws.sharedCredentialsFile", dir.resolve("missing-credentials").toString());
            System.setProperty("aws.configFile", dir.resolve("missing-config").toString());
            System.setProperty("aws.disableEc2Metadata", "true");
            extra.forEach(System::setProperty);
            body.run();
        } finally {
            saved.forEach((key, value) -> {
                if (value == null) {
                    System.clearProperty(key);
                } else {
                    System.setProperty(key, value);
                }
            });
            try (var files = Files.walk(dir)) {
                files.sorted(Comparator.reverseOrder()).forEach(path -> path.toFile().delete());
            }
        }
    }

    // Environment credentials come before web identity in the chain and cannot be cleared from a test.
    private static void withIrsa(Map<String, String> extra, ThrowingRunnable body) throws Exception {
        Assumptions.assumeTrue(
            System.getenv("AWS_ACCESS_KEY_ID") == null && System.getenv("AWS_SECRET_ACCESS_KEY") == null && System.getenv("AWS_SESSION_TOKEN") == null,
            "AWS environment credentials take precedence over IRSA in the default chain"
        );
        withWebIdentitySettings(extra, body);
    }

    private static LoopbackProxy recordingProxy(List<String> actions) throws Exception {
        return new LoopbackProxy(PROXY_USER, PROXY_PASSWORD, request -> {
            if (request.body().contains("Action=AssumeRoleWithWebIdentity")) {
                actions.add("AssumeRoleWithWebIdentity");
                return WEB_IDENTITY_XML;
            }
            actions.add("AssumeRole");
            return ASSUME_ROLE_XML;
        });
    }

    private static AbstractConnection.AwsClientConfig keylessConfig(LoopbackProxy proxy, String region, String stsEndpoint, String stsRoleArn) {
        return new AbstractConnection.AwsClientConfig(
            null, null, null, stsRoleArn, null, null, stsEndpoint, Duration.ofSeconds(900), region, null, null
        ).withProxy(new AbstractConnection.AwsProxyConfig("127.0.0.1", proxy.port(), PROXY_USER, PROXY_PASSWORD));
    }

    private static HttpServer directStsListener(AtomicInteger hits) throws Exception {
        var server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/", exchange -> {
            hits.incrementAndGet();
            exchange.getRequestBody().readAllBytes();
            exchange.sendResponseHeaders(500, -1);
            exchange.close();
        });
        server.start();
        return server;
    }

    @Test
    void credentialsProvider_shouldResolveWebIdentityCredentialsThroughTheProxy() throws Exception {
        var actions = new CopyOnWriteArrayList<String>();
        try (var proxy = recordingProxy(actions)) {
            withIrsa(Map.of("aws.endpointUrlSts", STS_ENDPOINT), () -> {
                var provider = ConnectionUtils.credentialsProvider(keylessConfig(proxy, "us-east-1", null, null));
                try {
                    assertThat(provider.resolveCredentials().accessKeyId(), is("ASIAWEBIDENTITY"));
                } finally {
                    ((SdkAutoCloseable) provider).close();
                }

                assertThat(actions, is(List.of("AssumeRoleWithWebIdentity")));
                // Credentials are sent preemptively, so the proxy never has to challenge.
                assertThat(proxy.count(407), is(0L));
                assertThat(proxy.authorized(), is(1L));
                assertThat(proxy.seen().getLast().target(), containsString("sts.proxy-test.invalid"));
            });
        }
    }

    @Test
    void credentialsProvider_shouldNeverSendTheWebIdentityTokenToTheStsEndpointOverride() throws Exception {
        var actions = new CopyOnWriteArrayList<String>();
        var overrideHits = new AtomicInteger();
        var overrideHost = directStsListener(overrideHits);
        try (var proxy = recordingProxy(actions)) {
            withIrsa(Map.of("aws.endpointUrlSts", STS_ENDPOINT), () -> {
                var override = "http://127.0.0.1:%d".formatted(overrideHost.getAddress().getPort());
                var provider = ConnectionUtils.credentialsProvider(keylessConfig(proxy, "us-east-1", override, null));
                try {
                    assertThat(provider.resolveCredentials().accessKeyId(), is("ASIAWEBIDENTITY"));
                } finally {
                    ((SdkAutoCloseable) provider).close();
                }

                assertThat(overrideHits.get(), is(0));
                assertThat(actions, is(List.of("AssumeRoleWithWebIdentity")));
                assertThat(proxy.seen().getLast().target(), containsString("sts.proxy-test.invalid"));
            });
        } finally {
            overrideHost.stop(0);
        }
    }

    private static AbstractConnection.AwsClientConfig noRegionConfig(String stsEndpoint) {
        return new AbstractConnection.AwsClientConfig(
            null, null, null, null, null, null, stsEndpoint, Duration.ofSeconds(900), null, null, null
        ).withProxy(new AbstractConnection.AwsProxyConfig("127.0.0.1", 3128, null, null));
    }

    @Test
    void proxiedWebIdentityStsClient_shouldUseTheRegionFromTheRegionChain() throws Exception {
        withWebIdentitySettings(Map.of("aws.region", "eu-west-3"), () -> {
            try (var client = ConnectionUtils.proxiedWebIdentityStsClient(noRegionConfig(null))) {
                assertThat(client.serviceClientConfiguration().region(), is(Region.EU_WEST_3));
                assertThat(client.serviceClientConfiguration().endpointOverride(), is(Optional.empty()));
            }
        });
    }

    @Test
    void proxiedWebIdentityStsClient_shouldUseTheGlobalEndpointWhenNoRegionIsFound() throws Exception {
        Assumptions.assumeTrue(
            System.getenv("AWS_REGION") == null && System.getenv("AWS_DEFAULT_REGION") == null,
            "A region is configured in the environment"
        );
        withWebIdentitySettings(Map.of(), () -> {
            try (var client = ConnectionUtils.proxiedWebIdentityStsClient(noRegionConfig(null))) {
                assertThat(client.serviceClientConfiguration().region(), is(Region.US_EAST_1));
                assertThat(client.serviceClientConfiguration().endpointOverride(), is(Optional.of(URI.create("https://sts.amazonaws.com"))));
            }
        });
    }

    @Test
    void proxiedWebIdentityStsClient_shouldIgnoreTheStsEndpointOverride() throws Exception {
        withWebIdentitySettings(Map.of("aws.region", "eu-west-3"), () -> {
            try (var client = ConnectionUtils.proxiedWebIdentityStsClient(noRegionConfig("https://sts.example.com"))) {
                assertThat(client.serviceClientConfiguration().endpointOverride(), is(Optional.empty()));
            }
        });
    }

    @Test
    void credentialsProvider_shouldBuildTheProxiedChainWithoutWebIdentitySettings() throws Exception {
        try (var proxy = recordingProxy(new CopyOnWriteArrayList<>())) {
            var provider = ConnectionUtils.credentialsProvider(keylessConfig(proxy, "us-east-1", STS_ENDPOINT, null));
            try {
                assertThat(provider, not(instanceOf(DefaultCredentialsProvider.class)));
                // System properties come first in the chain, as with the SDK default chain.
                assertThat(provider.resolveCredentials().accessKeyId(), is("AKIADEFAULTCHAIN"));
                assertThat(proxy.seen(), is(empty()));
            } finally {
                ((SdkAutoCloseable) provider).close();
            }
        }
    }

    @Test
    void credentialsProvider_shouldResolveAnEarlierChainSourceBeforeWebIdentity() throws Exception {
        try (var proxy = recordingProxy(new CopyOnWriteArrayList<>())) {
            var extra = Map.of("aws.accessKeyId", "AKIADEFAULTCHAIN", "aws.secretAccessKey", "default-chain-secret");
            withWebIdentitySettings(extra, () -> {
                var provider = ConnectionUtils.credentialsProvider(keylessConfig(proxy, "us-east-1", STS_ENDPOINT, null));
                try {
                    assertThat(provider.resolveCredentials().accessKeyId(), is("AKIADEFAULTCHAIN"));
                    assertThat(proxy.seen(), is(empty()));
                } finally {
                    ((SdkAutoCloseable) provider).close();
                }
            });
        }
    }

    @Test
    void proxiedWebIdentityCredentialsProvider_shouldBuildTheStsClientLazilyOnceAndCloseIt() throws Exception {
        withWebIdentitySettings(Map.of(), () -> {
            var built = new AtomicInteger();
            var closed = new AtomicBoolean();
            var provider = new ProxiedWebIdentityCredentialsProvider(() -> {
                built.incrementAndGet();
                return closeTrackingStsClient(closed);
            });
            assertThat(built.get(), is(0));

            // The stub client cannot answer, which only matters for forcing the lazy build.
            assertThrows(SdkException.class, provider::resolveCredentials);
            assertThrows(SdkException.class, provider::resolveCredentials);
            assertThat(built.get(), is(1));
            assertThat(closed.get(), is(false));

            provider.close();

            assertThat(closed.get(), is(true));
            assertThrows(IllegalStateException.class, provider::resolveCredentials);
            assertThat(built.get(), is(1));
        });
    }

    @Test
    void proxiedWebIdentityCredentialsProvider_shouldNotBuildAnStsClientWhenClosedBeforeTheFirstResolve() throws Exception {
        withWebIdentitySettings(Map.of(), () -> {
            var built = new AtomicInteger();
            var provider = new ProxiedWebIdentityCredentialsProvider(() -> {
                built.incrementAndGet();
                return closeTrackingStsClient(new AtomicBoolean());
            });

            provider.close();

            assertThrows(IllegalStateException.class, provider::resolveCredentials);
            assertThat(built.get(), is(0));
        });
    }

    @Test
    void stsClient_shouldCloseTheCredentialsProviderItWasBuiltWith() {
        var closed = new AtomicBoolean();
        var closeable = new CloseableCredentialsProvider(closed);

        StsClient.builder().region(Region.US_EAST_1).credentialsProvider(closeable).build().close();

        assertThat(closed.get(), is(true));
    }

    @Test
    void credentialsProvider_shouldProxyBothWebIdentityAndAssumeRoleCalls() throws Exception {
        var actions = new CopyOnWriteArrayList<String>();
        try (var proxy = recordingProxy(actions)) {
            withIrsa(Map.of("aws.endpointUrlSts", STS_ENDPOINT), () -> {
                var provider = ConnectionUtils.credentialsProvider(keylessConfig(proxy, "us-east-1", STS_ENDPOINT, "arn:aws:iam::123456789012:role/demo"));
                try {
                    assertThat(provider.resolveCredentials().accessKeyId(), is("ASIAPROXYTEST"));
                } finally {
                    ((SdkAutoCloseable) provider).close();
                }

                assertThat(actions, is(List.of("AssumeRoleWithWebIdentity", "AssumeRole")));
                assertThat(proxy.authorized(), is(2L));
            });
        }
    }

    private record CloseableCredentialsProvider(AtomicBoolean closed) implements AwsCredentialsProvider, SdkAutoCloseable {
        @Override
        public AwsCredentials resolveCredentials() {
            return AwsBasicCredentials.create("ak", "sk");
        }

        @Override
        public void close() {
            closed.set(true);
        }
    }

    private static StsClient closeTrackingStsClient(AtomicBoolean closed) {
        return (StsClient) Proxy.newProxyInstance(
            StsClient.class.getClassLoader(),
            new Class<?>[]{StsClient.class},
            (proxy, method, args) -> {
                if (method.getName().equals("close")) {
                    closed.set(true);
                    return null;
                }
                throw SdkClientException.create("stub STS client");
            }
        );
    }

    // --- rejectLinkLocalMetadataHost (SSRF guard) ---

    @Test
    void rejectLinkLocalMetadataHost_shouldRejectImdsAddress() {
        assertThrows(
            IllegalArgumentException.class,
            () -> ConnectionUtils.rejectLinkLocalMetadataHost(URI.create("http://169.254.169.254/latest/meta-data/"))
        );
    }

    @Test
    void rejectLinkLocalMetadataHost_shouldRejectAnyLinkLocalAddress() {
        assertThrows(
            IllegalArgumentException.class,
            () -> ConnectionUtils.rejectLinkLocalMetadataHost(URI.create("https://169.254.0.1"))
        );
    }

    @Test
    void rejectLinkLocalMetadataHost_shouldAllowLoopbackAndPrivateAddresses() {
        assertDoesNotThrow(() -> ConnectionUtils.rejectLinkLocalMetadataHost(URI.create("http://127.0.0.1:9000")));
        assertDoesNotThrow(() -> ConnectionUtils.rejectLinkLocalMetadataHost(URI.create("https://192.168.1.10")));
        assertDoesNotThrow(() -> ConnectionUtils.rejectLinkLocalMetadataHost(URI.create("https://10.0.0.1")));
    }

    @Test
    void rejectLinkLocalMetadataHost_shouldIgnoreUnresolvableHost() {
        // RFC 2606 reserves .invalid so it never resolves; the SDK surfaces the connection error later.
        assertDoesNotThrow(
            () -> ConnectionUtils.rejectLinkLocalMetadataHost(URI.create("https://this-host-does-not-exist.invalid"))
        );
    }

    @Test
    void rejectLinkLocalMetadataHost_shouldIgnoreUriWithoutHost() {
        assertDoesNotThrow(() -> ConnectionUtils.rejectLinkLocalMetadataHost(URI.create("/no/host")));
    }

    // --- configureClient ---

    @Test
    void configureClient_shouldIgnoreBlankEndpointOverride() {
        AbstractConnection.AwsClientConfig config = new AbstractConnection.AwsClientConfig(
            null, null, null, null, null, null, null, Duration.ofSeconds(900), "us-east-1", "", null, null
        );

        assertDoesNotThrow(() -> ConnectionUtils.configureClient(config, StsClient.builder()));
    }

    private static final String PROXY_USER = "proxy-user";
    private static final String PROXY_PASSWORD = "proxy-secret";
    private static final String S3_ENDPOINT = "http://s3.proxy-test.invalid:9000";
    private static final String STS_ENDPOINT = "http://sts.proxy-test.invalid:9001";
    private static final String LIST_BUCKETS_XML = """
        <ListAllMyBucketsResult><Owner><ID>owner</ID></Owner><Buckets><Bucket><Name>proxied-bucket</Name><CreationDate>2020-01-01T00:00:00.000Z</CreationDate></Bucket></Buckets></ListAllMyBucketsResult>""";
    private static final String ASSUME_ROLE_XML = """
        <AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleResult><Credentials><AccessKeyId>ASIAPROXYTEST</AccessKeyId><SecretAccessKey>assumed-secret</SecretAccessKey><SessionToken>assumed-token</SessionToken><Expiration>2099-01-01T00:00:00Z</Expiration></Credentials><AssumedRoleUser><AssumedRoleId>AROA:session</AssumedRoleId><Arn>arn:aws:sts::123456789012:assumed-role/demo/session</Arn></AssumedRoleUser></AssumeRoleResult><ResponseMetadata><RequestId>req</RequestId></ResponseMetadata></AssumeRoleResponse>""";

    @BeforeEach
    void setDefaultChainCredentials() {
        System.setProperty("aws.accessKeyId", "AKIADEFAULTCHAIN");
        System.setProperty("aws.secretAccessKey", "default-chain-secret");
    }

    @AfterEach
    void clearDefaultChainCredentials() {
        System.clearProperty("aws.accessKeyId");
        System.clearProperty("aws.secretAccessKey");
    }

    private static LoopbackProxy proxy() throws Exception {
        return new LoopbackProxy(
            PROXY_USER, PROXY_PASSWORD,
            request -> request.body().contains("Action=AssumeRole") ? ASSUME_ROLE_XML : LIST_BUCKETS_XML
        );
    }

    private static AbstractConnection.AwsClientConfig proxiedConfig(LoopbackProxy proxy, String password, String stsRoleArn) {
        return new AbstractConnection.AwsClientConfig(
            "AKIAPROXYTEST", "proxy-test-secret", null, stsRoleArn, null, null, STS_ENDPOINT,
            Duration.ofSeconds(900), "us-east-1", S3_ENDPOINT, null
        ).withProxy(new AbstractConnection.AwsProxyConfig("127.0.0.1", proxy.port(), PROXY_USER, password));
    }

    @Test
    void configureSyncClient_shouldAnswerTheProxyChallengeWithApache() throws Exception {
        try (var proxy = proxy(); var client = ConnectionUtils.configureSyncClient(proxiedConfig(proxy, PROXY_PASSWORD, null), S3Client.builder()).forcePathStyle(true).build()) {
            var buckets = client.listBuckets().buckets();

            assertThat(buckets.getFirst().name(), is("proxied-bucket"));
            // Credentials are sent preemptively, so the proxy never has to challenge.
            assertThat(proxy.count(407), is(0L));
            assertThat(proxy.authorized(), is(1L));
            assertThat(proxy.seen().getLast().target(), containsString("s3.proxy-test.invalid"));
        }
    }

    @Test
    void configureSyncClient_shouldFailWith407WhenTheProxyPasswordIsWrong() throws Exception {
        try (var proxy = proxy(); var client = ConnectionUtils.configureSyncClient(proxiedConfig(proxy, "wrong", null), S3Client.builder()).forcePathStyle(true).build()) {
            assertThrows(SdkException.class, client::listBuckets);

            assertThat(proxy.authorized(), is(0L));
            assertThat(proxy.count(407), greaterThan(0L));
        }
    }

    @Test
    void configureAsyncClient_shouldTunnelWithPreemptiveCredentialsWithNetty() throws Exception {
        try (var proxy = proxy(); var client = ConnectionUtils.configureAsyncClient(proxiedConfig(proxy, PROXY_PASSWORD, null), S3AsyncClient.builder()).forcePathStyle(true).build()) {
            var buckets = client.listBuckets().get().buckets();

            assertThat(buckets.getFirst().name(), is("proxied-bucket"));
            assertThat(proxy.seen().getFirst().method(), is("CONNECT"));
            assertThat(proxy.count(407), is(0L));
            assertThat(proxy.authorized(), is(1L));
        }
    }

    @Test
    void configureAsyncClient_shouldHonourPoolSettingsWithAProxy() throws Exception {
        try (var proxy = proxy(); var client = ConnectionUtils.configureAsyncClient(10, Duration.ofSeconds(5), proxiedConfig(proxy, PROXY_PASSWORD, null), S3AsyncClient.builder()).forcePathStyle(true).build()) {
            assertThat(client.listBuckets().get().buckets().getFirst().name(), is("proxied-bucket"));
            assertThat(proxy.authorized(), is(1L));
        }
    }

    @Test
    void credentialsProvider_shouldAssumeTheRoleThroughTheProxy() throws Exception {
        try (var proxy = proxy(); var client = ConnectionUtils.configureSyncClient(proxiedConfig(proxy, PROXY_PASSWORD, "arn:aws:iam::123456789012:role/demo"), S3Client.builder()).forcePathStyle(true).build()) {
            client.listBuckets();

            // One authenticated request for the STS call and one for the S3 call, both through the proxy.
            assertThat(proxy.authorized(), is(2L));
            assertThat(proxy.seen().stream().map(LoopbackProxy.Seen::target).toList(), hasItem(containsString("sts.proxy-test.invalid")));
        }
    }

    @Test
    void applyProxy_shouldRouteTheCrtClientThroughTheProxy() throws Exception {
        try (var proxy = proxy()) {
            var config = proxiedConfig(proxy, PROXY_PASSWORD, null);
            var builder = ConnectionUtils.applyProxy(
                config,
                S3AsyncClient.crtBuilder()
                    .credentialsProvider(ConnectionUtils.credentialsProvider(config))
                    .region(Region.US_EAST_1)
                    .endpointOverride(URI.create(S3_ENDPOINT))
                    .forcePathStyle(true)
            );

            try (var client = builder.build()) {
                assertThat(client.listBuckets().get().buckets().getFirst().name(), is("proxied-bucket"));
                assertThat(proxy.authorized(), greaterThan(0L));
            }
        }
    }

    @Test
    void configureSyncClient_shouldSendProxyAuthorizationOnTheFirstPutObjectThroughAStrictProxy() throws Exception {
        try (var proxy = new LoopbackProxy(PROXY_USER, PROXY_PASSWORD, request -> "", true);
             var client = ConnectionUtils.configureSyncClient(proxiedConfig(proxy, PROXY_PASSWORD, null), S3Client.builder()).forcePathStyle(true).build()) {
            client.putObject(b -> b.bucket("bucket").key("key"), RequestBody.fromString("some body"));

            var first = proxy.seen().getFirst();
            assertThat(first.method(), is("PUT"));
            assertThat(first.proxyAuthorization(), is("Basic " + Base64.getEncoder().encodeToString((PROXY_USER + ":" + PROXY_PASSWORD).getBytes(StandardCharsets.UTF_8))));
            assertThat(proxy.count(407), is(0L));
            assertThat(proxy.count(400), is(0L));
            assertThat(proxy.authorized(), is(1L));
        }
    }

    @Test
    void apacheProxyConfiguration_shouldEnablePreemptiveBasicAuthOnlyWithAUsername() {
        assertThat(ConnectionUtils.apacheProxyConfiguration(new AbstractConnection.AwsProxyConfig("proxy.example.com", 3128, "user", "pass")).preemptiveBasicAuthenticationEnabled(), is(true));
        assertThat(ConnectionUtils.apacheProxyConfiguration(new AbstractConnection.AwsProxyConfig("proxy.example.com", 3128, null, null)).preemptiveBasicAuthenticationEnabled(), is(false));
    }

    @Test
    void helpers_shouldBeNoOpsWithoutProxy() {
        var config = config("a", "b", null, null);

        assertDoesNotThrow(() -> ConnectionUtils.apacheHttpClientBuilder(config).build().close());
        assertDoesNotThrow(() -> ConnectionUtils.nettyHttpClientBuilder(config).build().close());
        var crt = S3AsyncClient.crtBuilder();
        assertThat(ConnectionUtils.applyProxy(config, crt) == crt, is(true));
        assertThat(config.proxy(), nullValue());
    }

    @Test
    void proxyConfigurations_shouldIgnoreJvmProxyPropertiesAndCarryTheExplicitValues() {
        var props = new String[]{"http.proxyHost", "http.proxyPort", "http.proxyUser", "http.proxyPassword", "http.nonProxyHosts", "https.proxyHost", "https.proxyPort", "https.proxyUser", "https.proxyPassword"};
        var values = new String[]{"jvm-proxy", "9999", "jvm-user", "jvm-pass", "*", "jvm-proxy", "9999", "jvm-user", "jvm-pass"};
        for (var i = 0; i < props.length; i++) {
            System.setProperty(props[i], values[i]);
        }
        try {
            var anonymous = new AbstractConnection.AwsProxyConfig("proxy.example.com", 3128, null, null);
            var apache = ConnectionUtils.apacheProxyConfiguration(anonymous);
            var netty = ConnectionUtils.nettyProxyConfiguration(anonymous);
            var crt = ConnectionUtils.crtProxyConfiguration(anonymous);

            assertThat(apache.host(), is("proxy.example.com"));
            assertThat(apache.port(), is(3128));
            assertThat(netty.host(), is("proxy.example.com"));
            assertThat(crt.host(), is("proxy.example.com"));
            assertThat(crt.port(), is(3128));
            for (var username : new String[]{apache.username(), netty.username(), crt.username()}) {
                assertThat(username, nullValue());
            }
            assertThat(apache.password(), nullValue());
            assertThat(netty.password(), nullValue());
            assertThat(crt.password(), nullValue());
            assertThat(crt.isUseEnvironmentVariableValues(), is(false));
            assertThat(apache.nonProxyHosts(), is(empty()));
            assertThat(netty.nonProxyHosts(), is(empty()));
            assertThat(crt.nonProxyHosts(), is(empty()));
        } finally {
            for (var prop : props) {
                System.clearProperty(prop);
            }
        }
    }

    @Test
    void apacheProxyConfiguration_shouldWrapIpv6HostsInTheEndpoint() {
        var apache = ConnectionUtils.apacheProxyConfiguration(new AbstractConnection.AwsProxyConfig("::1", 3128, null, null));

        assertThat(apache.host(), is("[::1]"));
        assertThat(apache.port(), is(3128));
    }

    @Test
    void rejectLinkLocalMetadataHost_shouldRejectTheMetadataRangeForABareHostAndNameTheProperty() {
        var exception = assertThrows(IllegalArgumentException.class, () -> ConnectionUtils.rejectLinkLocalMetadataHost("169.254.169.254", "proxy.address"));

        assertThat(exception.getMessage(), containsString("proxy.address"));
        assertDoesNotThrow(() -> ConnectionUtils.rejectLinkLocalMetadataHost("10.0.0.1", "proxy.address"));
    }

    @Test
    void credentialsProvider_shouldSignAssumeRoleWithTheConfiguredStaticKeys() throws Exception {
        var headers = assumeRoleRequestHeaders("AKIACONFIGURED", "configured-secret", "configured-session-token");

        assertThat(headers.getFirst("Authorization"), containsString("Credential=AKIACONFIGURED/"));
        assertThat(headers.getFirst("X-Amz-Security-Token"), is("configured-session-token"));
    }

    @Test
    void credentialsProvider_shouldSignAssumeRoleWithTheDefaultChainWithoutStaticKeys() throws Exception {
        var headers = assumeRoleRequestHeaders(null, null, null);

        assertThat(headers.getFirst("Authorization"), containsString("Credential=AKIADEFAULTCHAIN/"));
        assertThat(headers.getFirst("X-Amz-Security-Token"), nullValue());
    }

    private static Headers assumeRoleRequestHeaders(String accessKeyId, String secretKeyId, String sessionToken) throws Exception {
        var headers = new AtomicReference<Headers>();
        var server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/", exchange -> {
            headers.set(exchange.getRequestHeaders());
            exchange.getRequestBody().readAllBytes();
            var body = ASSUME_ROLE_XML.getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        server.start();
        try {
            var config = new AbstractConnection.AwsClientConfig(
                accessKeyId, secretKeyId, sessionToken, "arn:aws:iam::123456789012:role/demo", null, null,
                "http://127.0.0.1:%d".formatted(server.getAddress().getPort()), Duration.ofSeconds(900), "us-east-1", null, null
            );
            try (var provider = (StsClientClosingCredentialsProvider) ConnectionUtils.credentialsProvider(config)) {
                assertThat(provider.resolveCredentials().accessKeyId(), is("ASIAPROXYTEST"));
            }
            return headers.get();
        } finally {
            server.stop(0);
        }
    }
}
