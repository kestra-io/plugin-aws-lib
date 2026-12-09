package io.kestra.plugin.aws.shared;

import java.time.Duration;
import java.util.function.Supplier;

import io.kestra.core.http.client.configurations.ProxyConfiguration;
import io.kestra.core.models.annotations.PluginProperty;
import io.kestra.core.models.property.Property;
import io.kestra.core.models.tasks.Task;

import jakarta.annotation.Nullable;
import lombok.*;
import lombok.experimental.SuperBuilder;

@SuperBuilder
@ToString
@EqualsAndHashCode
@Getter
@NoArgsConstructor
public abstract class AbstractConnection extends Task implements AbstractConnectionInterface {

    protected Property<String> region;
    protected Property<String> endpointOverride;

    // Configuration for StaticCredentialsProvider
    @PluginProperty(secret = true, group = "advanced")
    @ToString.Exclude
    protected Property<String> accessKeyId;
    @PluginProperty(secret = true, group = "advanced")
    @ToString.Exclude
    protected Property<String> secretKeyId;
    @PluginProperty(secret = true, group = "advanced")
    @ToString.Exclude
    protected Property<String> sessionToken;

    // Configuration for AWS STS AssumeRole
    protected Property<String> stsRoleArn;
    protected Property<String> stsRoleExternalId;
    protected Property<String> stsRoleSessionName;
    protected Property<String> stsEndpointOverride;
    @Builder.Default
    protected Property<Duration> stsRoleSessionDuration = Property.ofValue(AbstractConnectionInterface.AWS_MIN_STS_ROLE_SESSION_DURATION);

    @PluginProperty(secret = true, group = "advanced")
    @ToString.Exclude
    protected Property<String> webIdentityToken;

    @PluginProperty(group = "connection")
    @ToString.Exclude
    protected ProxyConfiguration proxy;

    /**
     * Rendered HTTP proxy settings; the password is masked in {@link #toString()}.
     */
    public record AwsProxyConfig(String host, int port, @Nullable String username, @Nullable String password) {
        @Override
        public String toString() {
            return "AwsProxyConfig[host=" + host + ", port=" + port + ", username=" + username + ", password=" + (password == null ? null : "********") + "]";
        }
    }

    /**
     * Common AWS Client configuration properties.
     */
    public record AwsClientConfig(
        @Nullable String accessKeyId,
        @Nullable String secretKeyId,
        @Nullable String sessionToken,
        @Nullable String stsRoleArn,
        @Nullable String stsRoleExternalId,
        @Nullable String stsRoleSessionName,
        @Nullable String stsEndpointOverride,
        Duration stsRoleSessionDuration,
        @Nullable String region,
        @Nullable String endpointOverride,
        @Nullable String webIdentityToken,
        @Nullable Supplier<String> webIdentityTokenSupplier,
        @Nullable AwsProxyConfig proxy) {

        // The supplier is asked for a token on every STS call, so a refresh never replays an expired one.
        public AwsClientConfig {
            if (webIdentityTokenSupplier == null && webIdentityToken != null) {
                webIdentityTokenSupplier = () -> webIdentityToken;
            }
        }

        /**
         * @deprecated drops the proxy; use the canonical constructor, or copy a config with {@link #withStsRoleSessionDuration(Duration)} or {@link #withProxy(AwsProxyConfig)}.
         */
        @Deprecated
        public AwsClientConfig(
            @Nullable String accessKeyId,
            @Nullable String secretKeyId,
            @Nullable String sessionToken,
            @Nullable String stsRoleArn,
            @Nullable String stsRoleExternalId,
            @Nullable String stsRoleSessionName,
            @Nullable String stsEndpointOverride,
            Duration stsRoleSessionDuration,
            @Nullable String region,
            @Nullable String endpointOverride,
            @Nullable String webIdentityToken,
            @Nullable Supplier<String> webIdentityTokenSupplier) {
            this(accessKeyId, secretKeyId, sessionToken, stsRoleArn, stsRoleExternalId, stsRoleSessionName, stsEndpointOverride, stsRoleSessionDuration, region, endpointOverride, webIdentityToken, webIdentityTokenSupplier, null);
        }

        /**
         * @deprecated drops the proxy; use the canonical constructor, or copy a config with {@link #withStsRoleSessionDuration(Duration)} or {@link #withProxy(AwsProxyConfig)}.
         */
        @Deprecated
        public AwsClientConfig(
            @Nullable String accessKeyId,
            @Nullable String secretKeyId,
            @Nullable String sessionToken,
            @Nullable String stsRoleArn,
            @Nullable String stsRoleExternalId,
            @Nullable String stsRoleSessionName,
            @Nullable String stsEndpointOverride,
            Duration stsRoleSessionDuration,
            @Nullable String region,
            @Nullable String endpointOverride,
            @Nullable String webIdentityToken) {
            this(accessKeyId, secretKeyId, sessionToken, stsRoleArn, stsRoleExternalId, stsRoleSessionName, stsEndpointOverride, stsRoleSessionDuration, region, endpointOverride, webIdentityToken, null, null);
        }

        /**
         * @deprecated drops the web identity token and the proxy; use the canonical constructor, or copy a config with {@link #withStsRoleSessionDuration(Duration)} or {@link #withProxy(AwsProxyConfig)}.
         */
        @Deprecated
        public AwsClientConfig(
            @Nullable String accessKeyId,
            @Nullable String secretKeyId,
            @Nullable String sessionToken,
            @Nullable String stsRoleArn,
            @Nullable String stsRoleExternalId,
            @Nullable String stsRoleSessionName,
            @Nullable String stsEndpointOverride,
            Duration stsRoleSessionDuration,
            @Nullable String region,
            @Nullable String endpointOverride) {
            this(accessKeyId, secretKeyId, sessionToken, stsRoleArn, stsRoleExternalId, stsRoleSessionName, stsEndpointOverride, stsRoleSessionDuration, region, endpointOverride, null, null, null);
        }

        @Override
        public String toString() {
            return "AwsClientConfig[accessKeyId=" + mask(accessKeyId)
                + ", secretKeyId=" + mask(secretKeyId)
                + ", sessionToken=" + mask(sessionToken)
                + ", stsRoleArn=" + stsRoleArn
                + ", stsRoleExternalId=" + stsRoleExternalId
                + ", stsRoleSessionName=" + stsRoleSessionName
                + ", stsEndpointOverride=" + stsEndpointOverride
                + ", stsRoleSessionDuration=" + stsRoleSessionDuration
                + ", region=" + region
                + ", endpointOverride=" + endpointOverride
                + ", webIdentityToken=" + mask(webIdentityToken)
                + ", webIdentityTokenSupplier=" + (webIdentityTokenSupplier == null ? null : "set")
                + ", proxy=" + proxy + "]";
        }

        private static String mask(@Nullable final String secret) {
            return secret == null ? null : "****";
        }

        public AwsClientConfig withStsRoleSessionDuration(final Duration stsRoleSessionDuration) {
            return new AwsClientConfig(accessKeyId, secretKeyId, sessionToken, stsRoleArn, stsRoleExternalId, stsRoleSessionName, stsEndpointOverride, stsRoleSessionDuration, region, endpointOverride, webIdentityToken, webIdentityTokenSupplier, proxy);
        }

        public AwsClientConfig withProxy(@Nullable final AwsProxyConfig proxy) {
            return new AwsClientConfig(accessKeyId, secretKeyId, sessionToken, stsRoleArn, stsRoleExternalId, stsRoleSessionName, stsEndpointOverride, stsRoleSessionDuration, region, endpointOverride, webIdentityToken, webIdentityTokenSupplier, proxy);
        }
    }
}
