package io.kestra.plugin.aws.shared;

import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.time.Duration;
import java.util.function.Supplier;
import java.util.stream.Stream;

import org.apache.commons.lang3.StringUtils;

import io.kestra.core.exceptions.IllegalVariableEvaluationException;

import software.amazon.awssdk.auth.credentials.*;
import software.amazon.awssdk.awscore.AwsClient;
import software.amazon.awssdk.awscore.client.builder.AwsAsyncClientBuilder;
import software.amazon.awssdk.awscore.client.builder.AwsClientBuilder;
import software.amazon.awssdk.awscore.client.builder.AwsSyncClientBuilder;
import software.amazon.awssdk.awscore.retry.AwsRetryStrategy;
import software.amazon.awssdk.core.SdkSystemSetting;
import software.amazon.awssdk.core.exception.SdkClientException;
import software.amazon.awssdk.http.apache.ApacheHttpClient;
import software.amazon.awssdk.http.nio.netty.NettyNioAsyncHttpClient;
import software.amazon.awssdk.http.nio.netty.ProxyConfiguration;
import software.amazon.awssdk.regions.Region;
import software.amazon.awssdk.regions.providers.DefaultAwsRegionProviderChain;
import software.amazon.awssdk.services.s3.S3CrtAsyncClientBuilder;
import software.amazon.awssdk.services.s3.crt.S3CrtProxyConfiguration;
import software.amazon.awssdk.services.sts.StsClient;
import software.amazon.awssdk.services.sts.StsClientBuilder;
import software.amazon.awssdk.services.sts.auth.StsAssumeRoleCredentialsProvider;
import software.amazon.awssdk.services.sts.auth.StsAssumeRoleWithWebIdentityCredentialsProvider;
import software.amazon.awssdk.services.sts.model.AssumeRoleRequest;
import software.amazon.awssdk.services.sts.model.AssumeRoleWithWebIdentityRequest;
import software.amazon.awssdk.services.sts.model.IdpCommunicationErrorException;
import software.amazon.awssdk.utils.SdkAutoCloseable;

public class ConnectionUtils {
    /**
     * Factory method for constructing a new {@link AwsCredentialsProvider} for the given AWS Client config.
     *
     * @param awsClientConfig The AwsClientConfig.
     * @return a new {@link AwsCredentialsProvider} instance.
     */
    public static AwsCredentialsProvider credentialsProvider(final AbstractConnection.AwsClientConfig awsClientConfig) {

        if (awsClientConfig.webIdentityTokenSupplier() != null) {
            requireUsableWebIdentity(awsClientConfig);
            var stsClient = stsClientBuilder(awsClientConfig).credentialsProvider(AnonymousCredentialsProvider.create()).build();
            return new StsClientClosingCredentialsProvider(stsAssumeRoleWithWebIdentityCredentialsProvider(awsClientConfig, stsClient), stsClient);
        }

        if (StringUtils.isNotEmpty(awsClientConfig.stsRoleArn())) {
            if (!hasStaticKeys(awsClientConfig) && awsClientConfig.proxy() != null) {
                // Signed with the default chain, so proxy its web identity call too; the wrapper owns the base provider.
                var baseProvider = defaultCredentialsProvider(awsClientConfig);
                StsClient stsClient = null;
                try {
                    stsClient = stsClientBuilder(awsClientConfig).credentialsProvider(baseProvider).build();
                    return new StsClientClosingCredentialsProvider(stsAssumeRoleCredentialsProvider(awsClientConfig, stsClient), stsClient, baseProvider);
                } catch (RuntimeException e) {
                    if (stsClient != null) {
                        stsClient.close();
                    }
                    if (baseProvider instanceof SdkAutoCloseable closeable) {
                        closeable.close();
                    }
                    throw e;
                }
            }
            var stsClient = stsClient(awsClientConfig);
            return new StsClientClosingCredentialsProvider(stsAssumeRoleCredentialsProvider(awsClientConfig, stsClient), stsClient);
        }

        if (hasStaticKeys(awsClientConfig)) {
            return staticCredentialsProvider(awsClientConfig);
        }

        return defaultCredentialsProvider(awsClientConfig);
    }

    static AwsCredentialsProvider defaultCredentialsProvider(final AbstractConnection.AwsClientConfig awsClientConfig) {
        return defaultCredentialsProvider(awsClientConfig, () -> proxiedWebIdentityStsClient(awsClientConfig));
    }

    /**
     * Without a proxy this is the SDK default chain, unchanged. With one it is the same chain in the same order, except that
     * the web identity entry (EKS IRSA) calls STS through the proxy. Container and instance-metadata credentials are link-local
     * and stay direct. Profile-based role assumption, SSO and {@code credential_process} are built inside the SDK profile provider,
     * which cannot take an injected client: they are not proxied.
     */
    static AwsCredentialsProvider defaultCredentialsProvider(final AbstractConnection.AwsClientConfig awsClientConfig, final Supplier<StsClient> webIdentityStsClient) {
        if (awsClientConfig.proxy() == null) {
            return DefaultCredentialsProvider.builder().build();
        }

        var chain = AwsCredentialsProviderChain.builder()
            .reuseLastProviderEnabled(true)
            .addCredentialsProvider(SystemPropertyCredentialsProvider.create())
            .addCredentialsProvider(EnvironmentVariableCredentialsProvider.create());

        // The SDK builder throws when these are missing, so skip the entry like the default chain does.
        if (SdkSystemSetting.AWS_WEB_IDENTITY_TOKEN_FILE.getStringValue().isPresent() && SdkSystemSetting.AWS_ROLE_ARN.getStringValue().isPresent()) {
            chain.addCredentialsProvider(new ProxiedWebIdentityCredentialsProvider(webIdentityStsClient));
        }

        return chain
            .addCredentialsProvider(ProfileCredentialsProvider.create())
            .addCredentialsProvider(ContainerCredentialsProvider.builder().build())
            .addCredentialsProvider(InstanceProfileCredentialsProvider.create())
            .build();
    }

    private static StsClient proxiedWebIdentityStsClient(final AbstractConnection.AwsClientConfig awsClientConfig) {
        return proxiedWebIdentityStsClient(awsClientConfig, () -> new DefaultAwsRegionProviderChain().getRegion());
    }

    // Same as the SDK IRSA client (unsigned call, region chain, us-east-1 + global endpoint as last resort, retry on IdP errors), plus the task proxy.
    static StsClient proxiedWebIdentityStsClient(final AbstractConnection.AwsClientConfig awsClientConfig, final Supplier<Region> regionChain) {
        var builder = stsClientBuilder(awsClientConfig)
            .credentialsProvider(AnonymousCredentialsProvider.create())
            .overrideConfiguration(o -> o.retryStrategy(
                AwsRetryStrategy.defaultRetryStrategy().toBuilder().retryOnException(IdpCommunicationErrorException.class).build()
            ));
        if (awsClientConfig.region() == null) {
            try {
                builder.region(regionChain.get());
            } catch (SdkClientException e) {
                builder.region(Region.US_EAST_1);
                // The SDK also pins the global endpoint here; an explicit endpoint, however configured, always wins.
                if (StringUtils.isBlank(awsClientConfig.stsEndpointOverride()) && !hasStsEndpointSetting()) {
                    builder.endpointOverride(URI.create("https://sts.amazonaws.com"));
                }
            }
        }
        return builder.build();
    }

    private static boolean hasStsEndpointSetting() {
        return Stream.of("AWS_ENDPOINT_URL_STS", "AWS_ENDPOINT_URL")
            .anyMatch(name -> StringUtils.isNotBlank(System.getenv(name)))
            || Stream.of("aws.endpointUrlSts", "aws.endpointUrl")
            .anyMatch(name -> StringUtils.isNotBlank(System.getProperty(name)));
    }

    public static StaticCredentialsProvider staticCredentialsProvider(final AbstractConnection.AwsClientConfig awsClientConfig) {
        final AwsCredentials credentials;
        if (StringUtils.isNotEmpty(awsClientConfig.sessionToken())) {
            credentials = AwsSessionCredentials.create(
                awsClientConfig.accessKeyId(),
                awsClientConfig.secretKeyId(),
                awsClientConfig.sessionToken()
            );
        } else {
            credentials = AwsBasicCredentials.create(
                awsClientConfig.accessKeyId(),
                awsClientConfig.secretKeyId()
            );
        }
        return StaticCredentialsProvider.create(credentials);
    }

    // Fail instead of falling back to the worker's own identity when keyless auth is configured but unusable.
    private static void requireUsableWebIdentity(final AbstractConnection.AwsClientConfig awsClientConfig) {
        if (StringUtils.isEmpty(awsClientConfig.stsRoleArn())) {
            throw new IllegalArgumentException("webIdentityToken is set but stsRoleArn is empty: set stsRoleArn to the ARN of the role to assume with the token.");
        }
        if (awsClientConfig.webIdentityToken() != null && awsClientConfig.webIdentityToken().isBlank()) {
            throw new IllegalArgumentException("webIdentityToken is blank: check that the webIdentityToken expression, e.g. `oidcToken(...)`, returns a token on this instance.");
        }
    }

    /**
     * Assumes the role with an OIDC token through an unsigned STS call, re-reading the token on every refresh.
     * The returned provider does not close its {@link StsClient}: prefer {@link #credentialsProvider}.
     */
    public static StsAssumeRoleWithWebIdentityCredentialsProvider stsAssumeRoleWithWebIdentityCredentialsProvider(final AbstractConnection.AwsClientConfig awsClientConfig) {
        return stsAssumeRoleWithWebIdentityCredentialsProvider(
            awsClientConfig,
            stsClientBuilder(awsClientConfig).credentialsProvider(AnonymousCredentialsProvider.create()).build()
        );
    }

    private static StsAssumeRoleWithWebIdentityCredentialsProvider stsAssumeRoleWithWebIdentityCredentialsProvider(
        final AbstractConnection.AwsClientConfig awsClientConfig, final StsClient stsClient) {
        var roleSessionName = roleSessionName(awsClientConfig);

        return StsAssumeRoleWithWebIdentityCredentialsProvider.builder()
            .stsClient(stsClient)
            .refreshRequest(() -> webIdentityRequest(awsClientConfig, roleSessionName))
            .build();
    }

    static AssumeRoleWithWebIdentityRequest webIdentityRequest(final AbstractConnection.AwsClientConfig awsClientConfig, final String roleSessionName) {
        return AssumeRoleWithWebIdentityRequest.builder()
            .roleArn(awsClientConfig.stsRoleArn())
            .roleSessionName(roleSessionName)
            .durationSeconds((int) awsClientConfig.stsRoleSessionDuration().toSeconds())
            .webIdentityToken(awsClientConfig.webIdentityTokenSupplier().get())
            .build();
    }

    /**
     * The returned provider does not close its {@link StsClient}: prefer {@link #credentialsProvider}.
     * Without static keys, the base credentials of the {@code AssumeRole} call come from the SDK default chain, which is not proxied here.
     */
    public static StsAssumeRoleCredentialsProvider stsAssumeRoleCredentialsProvider(final AbstractConnection.AwsClientConfig awsClientConfig) {
        return stsAssumeRoleCredentialsProvider(awsClientConfig, stsClient(awsClientConfig));
    }

    private static StsAssumeRoleCredentialsProvider stsAssumeRoleCredentialsProvider(
        final AbstractConnection.AwsClientConfig awsClientConfig, final StsClient stsClient) {
        var roleSessionName = roleSessionName(awsClientConfig);

        var assumeRoleRequest = AssumeRoleRequest.builder()
            .roleArn(awsClientConfig.stsRoleArn())
            .roleSessionName(roleSessionName)
            .durationSeconds((int) awsClientConfig.stsRoleSessionDuration().toSeconds())
            .externalId(awsClientConfig.stsRoleExternalId())
            .build();

        return StsAssumeRoleCredentialsProvider.builder()
            .stsClient(stsClient)
            .refreshRequest(assumeRoleRequest)
            .build();
    }

    private static String roleSessionName(final AbstractConnection.AwsClientConfig awsClientConfig) {
        var roleSessionName = awsClientConfig.stsRoleSessionName();
        return roleSessionName != null ? roleSessionName : "kestra-plugin-s3-" + System.currentTimeMillis();
    }

    /**
     * The client signs with the configured static keys, otherwise with the SDK default chain, whose own calls are not proxied here.
     */
    public static StsClient stsClient(final AbstractConnection.AwsClientConfig awsClientConfig) {
        var builder = stsClientBuilder(awsClientConfig);
        if (hasStaticKeys(awsClientConfig)) {
            builder.credentialsProvider(staticCredentialsProvider(awsClientConfig));
        }
        return builder.build();
    }

    private static boolean hasStaticKeys(final AbstractConnection.AwsClientConfig awsClientConfig) {
        return StringUtils.isNotEmpty(awsClientConfig.accessKeyId()) && StringUtils.isNotEmpty(awsClientConfig.secretKeyId());
    }

    private static StsClientBuilder stsClientBuilder(final AbstractConnection.AwsClientConfig awsClientConfig) {
        var builder = StsClient.builder()
            .httpClientBuilder(serviceDefaults -> apacheHttpClientBuilder(awsClientConfig).build());

        final String stsEndpointOverride = awsClientConfig.stsEndpointOverride();
        if (StringUtils.isNotBlank(stsEndpointOverride)) {
            URI stsEndpointUri = URI.create(stsEndpointOverride.trim());
            rejectLinkLocalMetadataHost(stsEndpointUri);
            builder.applyMutation(stsClientBuilder -> stsClientBuilder.endpointOverride(stsEndpointUri));
        }

        final String regionString = awsClientConfig.region();
        if (regionString != null) {
            builder.applyMutation(stsClientBuilder -> stsClientBuilder.region(Region.of(regionString)));
        }
        return builder;
    }

    // An explicit proxy always wins: no JVM property / environment lookup, so no NO_PROXY bypass or foreign credentials.
    static software.amazon.awssdk.http.apache.ProxyConfiguration apacheProxyConfiguration(final AbstractConnection.AwsProxyConfig proxy) {
        var host = proxy.host().contains(":") ? "[" + proxy.host() + "]" : proxy.host();
        return software.amazon.awssdk.http.apache.ProxyConfiguration.builder()
            .endpoint(URI.create("http://" + host + ":" + proxy.port()))
            .username(proxy.username())
            .password(proxy.password())
            // Otherwise a request body's 407 retry reaches strict proxies (squid) as a malformed request (400)
            .preemptiveBasicAuthenticationEnabled(proxy.username() != null)
            .useSystemPropertyValues(false)
            .useEnvironmentVariableValues(false)
            .build();
    }

    static ProxyConfiguration nettyProxyConfiguration(final AbstractConnection.AwsProxyConfig proxy) {
        return ProxyConfiguration.builder()
            .host(proxy.host())
            .port(proxy.port())
            .scheme("http")
            .username(proxy.username())
            .password(proxy.password())
            .useSystemPropertyValues(false)
            .useEnvironmentVariableValues(false)
            .build();
    }

    static S3CrtProxyConfiguration crtProxyConfiguration(final AbstractConnection.AwsProxyConfig proxy) {
        return S3CrtProxyConfiguration.builder()
            .host(proxy.host())
            .port(proxy.port())
            .scheme("http")
            .username(proxy.username())
            .password(proxy.password())
            .useSystemPropertyValues(false)
            .useEnvironmentVariableValues(false)
            .build();
    }

    /**
     * Apache HTTP client builder with the library pool defaults, routed through the configured proxy when there is one.
     * Pass the result to {@code httpClientBuilder(..)} so the SDK owns the client lifecycle.
     */
    public static ApacheHttpClient.Builder apacheHttpClientBuilder(final AbstractConnection.AwsClientConfig clientConfig) {
        var builder = ApacheHttpClient.builder()
            // 100 balances burst headroom against file-descriptor exhaustion under concurrent executions.
            .maxConnections(100)
            .connectionTimeout(Duration.ofSeconds(10));

        var proxy = clientConfig.proxy();
        if (proxy != null) {
            builder.proxyConfiguration(apacheProxyConfiguration(proxy));
        }
        return builder;
    }

    /**
     * Netty HTTP client builder, routed through the configured proxy when there is one.
     * Pass the result to {@code httpClientBuilder(..)} so the SDK owns the client lifecycle.
     */
    public static NettyNioAsyncHttpClient.Builder nettyHttpClientBuilder(final AbstractConnection.AwsClientConfig clientConfig) {
        var builder = NettyNioAsyncHttpClient.builder();

        var proxy = clientConfig.proxy();
        if (proxy != null) {
            builder.proxyConfiguration(nettyProxyConfiguration(proxy));
        }
        return builder;
    }

    /**
     * Routes the S3 CRT client through the configured proxy; no-op when there is none.
     */
    public static S3CrtAsyncClientBuilder applyProxy(final AbstractConnection.AwsClientConfig clientConfig, final S3CrtAsyncClientBuilder builder) {
        var proxy = clientConfig.proxy();
        if (proxy != null) {
            builder.httpConfiguration(http -> http.proxyConfiguration(crtProxyConfiguration(proxy)));
        }
        return builder;
    }

    /**
     * Configures and returns the given {@link AwsSyncClientBuilder}.
     */
    public static <C extends AwsClient, B extends AwsClientBuilder<B, C> & AwsSyncClientBuilder<B, C>> B configureSyncClient(
        final AbstractConnection.AwsClientConfig clientConfig, final B builder) throws IllegalVariableEvaluationException {

        builder
            // Use the httpClientBuilder to delegate the lifecycle management of the HTTP client to the AWS SDK
            .httpClientBuilder(serviceDefaults -> apacheHttpClientBuilder(clientConfig).build());

        return configureClient(clientConfig, builder);
    }

    /**
     * Configures and returns the given {@link AwsAsyncClientBuilder}.
     */
    public static <C extends AwsClient, B extends AwsClientBuilder<B, C> & AwsAsyncClientBuilder<B, C>> B configureAsyncClient(
        final AbstractConnection.AwsClientConfig clientConfig, final B builder) {

        builder
            // Use the httpClientBuilder to delegate the lifecycle management of the HTTP client to the AWS SDK
            .httpClientBuilder(serviceDefaults -> nettyHttpClientBuilder(clientConfig).build());
        return configureClient(clientConfig, builder);
    }

    /**
     * Configures and returns the given {@link AwsAsyncClientBuilder}.
     */
    public static <C extends AwsClient, B extends AwsClientBuilder<B, C> & AwsAsyncClientBuilder<B, C>> B configureAsyncClient(
        final int maxConcurrency,
        final Duration connectionAcquisitionTimeout,
        final AbstractConnection.AwsClientConfig clientConfig, final B builder) {

        builder
            // Use the httpClientBuilder to delegate the lifecycle management of the HTTP client to the AWS SDK
            .httpClientBuilder(
                serviceDefaults -> nettyHttpClientBuilder(clientConfig)
                    .maxConcurrency(maxConcurrency)
                    .connectionAcquisitionTimeout(connectionAcquisitionTimeout)
                    .build()
            );
        return configureClient(clientConfig, builder);
    }

    /**
     * Configures and returns the given {@link AwsClientBuilder}.
     */
    public static <C extends AwsClient, B extends AwsClientBuilder<B, C>> B configureClient(
        final AbstractConnection.AwsClientConfig clientConfig, final B builder) {

        builder.credentialsProvider(ConnectionUtils.credentialsProvider(clientConfig));

        if (clientConfig.region() != null) {
            builder.region(Region.of(clientConfig.region()));
        }

        if (StringUtils.isNotBlank(clientConfig.endpointOverride())) {
            URI endpointOverride = URI.create(clientConfig.endpointOverride().trim());
            rejectLinkLocalMetadataHost(endpointOverride);
            builder.endpointOverride(endpointOverride);
        }
        return builder;
    }

    /**
     * Rejects endpoint overrides that resolve to the 169.254.0.0/16 link-local range, which hosts
     * cloud provider instance-metadata services (e.g. AWS IMDS at 169.254.169.254). Blocking only this
     * range prevents SSRF-based credential exfiltration while still allowing legitimate self-hosted
     * S3-compatible endpoints on RFC-1918 private addresses (e.g. on-prem MinIO).
     */
    public static void rejectLinkLocalMetadataHost(final URI endpointOverride) {
        if (isLinkLocal(endpointOverride.getHost())) {
            throw new IllegalArgumentException(
                "Endpoint override '" + endpointOverride + "' resolves to a link-local address (169.254.0.0/16), " +
                    "which is used by cloud instance-metadata services and is not allowed for security reasons."
            );
        }
    }

    /**
     * Same guard as {@link #rejectLinkLocalMetadataHost(URI)} for a bare host, naming the offending property in the error.
     */
    public static void rejectLinkLocalMetadataHost(final String host, final String propertyName) {
        if (isLinkLocal(host)) {
            throw new IllegalArgumentException(
                propertyName + " '" + host + "' resolves to a link-local address (169.254.0.0/16), " +
                    "which is used by cloud instance-metadata services and is not allowed for security reasons."
            );
        }
    }

    private static boolean isLinkLocal(final String host) {
        if (host == null) {
            return false;
        }
        try {
            var octets = InetAddress.getByName(host).getAddress();
            return octets.length == 4 && (octets[0] & 0xFF) == 169 && (octets[1] & 0xFF) == 254;
        } catch (UnknownHostException e) {
            // Host doesn't resolve; let the AWS SDK surface the connection error downstream.
            return false;
        }
    }
}
