package io.kestra.plugin.aws.shared;

import java.net.Proxy;
import java.time.Duration;

import io.kestra.core.exceptions.IllegalVariableEvaluationException;
import io.kestra.core.exceptions.KestraRuntimeException;
import io.kestra.core.http.client.configurations.ProxyConfiguration;
import io.kestra.core.models.annotations.PluginProperty;
import io.kestra.core.models.property.Property;
import io.kestra.core.runners.RunContext;

import io.swagger.v3.oas.annotations.media.Schema;

public interface AbstractConnectionInterface {

    Duration AWS_MIN_STS_ROLE_SESSION_DURATION = Duration.ofSeconds(900);

    @Schema(
        title = "Access Key Id in order to connect to AWS",
        description = "If no credentials are defined, we will use the [default credentials provider chain](https://docs.aws.amazon.com/sdk-for-java/latest/developer-guide/credentials-chain.html) to fetch credentials."
    )
    @PluginProperty(group = "advanced", secret = true)
    Property<String> getAccessKeyId();

    @Schema(
        title = "Secret Key Id in order to connect to AWS",
        description = "If no credentials are defined, we will use the [default credentials provider chain](https://docs.aws.amazon.com/sdk-for-java/latest/developer-guide/credentials-chain.html) to fetch credentials."
    )
    @PluginProperty(group = "advanced", secret = true)
    Property<String> getSecretKeyId();

    @Schema(
        title = "AWS session token, retrieved from an AWS token service, used for authenticating that this user has received temporary permissions to access a given resource",
        description = "If no credentials are defined, we will use the [default credentials provider chain](https://docs.aws.amazon.com/sdk-for-java/latest/developer-guide/credentials-chain.html) to fetch credentials."
    )
    @PluginProperty(group = "connection", secret = true)
    Property<String> getSessionToken();

    @Schema(
        title = "AWS STS Role",
        description = "The Amazon Resource Name (ARN) of the role to assume. If set the task will use the `StsAssumeRoleCredentialsProvider`. If no credentials are defined, we will use the [default credentials provider chain](https://docs.aws.amazon.com/sdk-for-java/latest/developer-guide/credentials-chain.html) to fetch credentials."
    )
    @PluginProperty(group = "advanced")
    Property<String> getStsRoleArn();

    @Schema(
        title = "OIDC token to assume the STS role with",
        description = """
            When set together with `stsRoleArn`, the role is assumed through `AssumeRoleWithWebIdentity` and no AWS credentials are needed at all: AWS verifies the token against the identity provider that issued it.
            Use `{{ oidcToken(audience='sts.amazonaws.com') }}` to have Kestra Enterprise mint one for the running execution.
            The resulting credentials last `stsRoleSessionDuration`; the token expression is rendered again at every refresh, so a short-lived token keeps working for a long task."""
    )
    @PluginProperty(group = "advanced", secret = true)
    default Property<String> getWebIdentityToken() {
        return null;
    }

    @Schema(
        title = "AWS STS External Id",
        description = " A unique identifier that might be required when you assume a role in another account. This property is only used when an `stsRoleArn` is defined."
    )
    @PluginProperty(group = "advanced")
    Property<String> getStsRoleExternalId();

    @Schema(
        title = "AWS STS Session name",
        description = "This property is only used when an `stsRoleArn` is defined."
    )
    @PluginProperty(group = "advanced")
    Property<String> getStsRoleSessionName();

    @Schema(
        title = "AWS STS Session duration",
        description = "The duration of the role session (default: 15 minutes, i.e., PT15M). This property is only used when an `stsRoleArn` is defined."
    )
    @PluginProperty(group = "execution")
    Property<Duration> getStsRoleSessionDuration();

    @Schema(
        title = "The AWS STS endpoint with which the SDKClient should communicate"
    )
    @PluginProperty(group = "advanced")
    Property<String> getStsEndpointOverride();

    @Schema(
        title = "AWS region with which the SDK should communicate"
    )
    @PluginProperty(group = "connection")
    Property<String> getRegion();

    @Schema(
        title = "The endpoint with which the SDK should communicate",
        description = "This property allows you to use a different S3 compatible storage backend."
    )
    @PluginProperty(group = "advanced")
    Property<String> getEndpointOverride();

    @Schema(
        title = "HTTP proxy used by the AWS clients this connection builds",
        description = """
            Routes the AWS SDK calls made by the clients this connection builds, including STS, through an HTTP proxy. The proxy is used only when `address` is set, and `port` is then required.
            `type` defaults to `DIRECT` and must be set to `HTTP`: `DIRECT` and `SOCKS` are rejected when `address` is set. When `username` is set, it is sent to the proxy with the optional `password` using Basic authentication.
            When a proxy is set, the clients this connection builds ignore the JVM proxy properties and the `HTTP_PROXY` / `NO_PROXY` environment variables.
            When `accessKeyId` and `secretKeyId` are not both set, the credentials of the worker are resolved through the proxy as well when they come from a web identity token file (`AWS_WEB_IDENTITY_TOKEN_FILE`, EKS IRSA), including the base credentials used to assume `stsRoleArn`. Container (Pod Identity) and instance metadata credentials are link-local and stay direct. Profile-based role assumption, SSO and `credential_process` are not proxied. The SDK profile provider reads only the JVM proxy properties of the worker (`-Dhttps.proxyHost`, `-Dhttps.proxyPort`), so set them for these.

            ```yaml
            proxy:
              type: HTTP
              address: proxy.example.com
              port: 3128
              username: "{{ secret('PROXY_USERNAME') }}"
              password: "{{ secret('PROXY_PASSWORD') }}"
            ```"""
    )
    @PluginProperty(group = "connection")
    default ProxyConfiguration getProxy() {
        return null;
    }

    default AbstractConnection.AwsClientConfig awsClientConfig(final RunContext runContext) throws IllegalVariableEvaluationException {
        return new AbstractConnection.AwsClientConfig(
            runContext.render(this.getAccessKeyId()).as(String.class).orElse(null),
            runContext.render(this.getSecretKeyId()).as(String.class).orElse(null),
            runContext.render(this.getSessionToken()).as(String.class).orElse(null),
            runContext.render(this.getStsRoleArn()).as(String.class).orElse(null),
            runContext.render(this.getStsRoleExternalId()).as(String.class).orElse(null),
            runContext.render(this.getStsRoleSessionName()).as(String.class).orElse(null),
            runContext.render(this.getStsEndpointOverride()).as(String.class).orElse(null),
            runContext.render(this.getStsRoleSessionDuration()).as(Duration.class).orElse(null),
            runContext.render(this.getRegion()).as(String.class).orElse(null),
            runContext.render(this.getEndpointOverride()).as(String.class).orElse(null),
            null,
            this.getWebIdentityToken() == null ? null : () -> freshWebIdentityToken(runContext),
            renderProxy(runContext)
        );
    }

    private AbstractConnection.AwsProxyConfig renderProxy(final RunContext runContext) throws IllegalVariableEvaluationException {
        final var proxy = this.getProxy();
        if (proxy == null) {
            return null;
        }

        final var rRawAddress = runContext.render(proxy.getAddress()).as(String.class).filter(value -> !value.isBlank()).orElse(null);
        if (rRawAddress == null) {
            return null;
        }
        final var rAddress = normalizeProxyAddress(rRawAddress);
        ConnectionUtils.rejectLinkLocalMetadataHost(rAddress, "proxy.address");

        final var rType = runContext.render(proxy.getType()).as(Proxy.Type.class).orElse(Proxy.Type.HTTP);
        if (rType == Proxy.Type.SOCKS) {
            throw new IllegalArgumentException("proxy.type SOCKS is not supported by the AWS SDK clients: use HTTP.");
        }
        if (rType == Proxy.Type.DIRECT) {
            throw new IllegalArgumentException("proxy.address is set but proxy.type is DIRECT: set proxy.type to HTTP.");
        }

        final var rPort = runContext.render(proxy.getPort()).as(Integer.class)
            .orElseThrow(() -> new IllegalArgumentException("proxy.port is required when proxy.address is set."));
        if (rPort < 1 || rPort > 65535) {
            throw new IllegalArgumentException("proxy.port must be between 1 and 65535, got " + rPort + ".");
        }
        final var rUsername = runContext.render(proxy.getUsername()).as(String.class).filter(value -> !value.isBlank()).orElse(null);
        final var rPassword = rUsername == null ? null : runContext.render(proxy.getPassword()).as(String.class).orElse("");

        return new AbstractConnection.AwsProxyConfig(rAddress, rPort, rUsername, rPassword);
    }

    private static String normalizeProxyAddress(final String rawAddress) {
        var address = rawAddress.trim();
        if (address.startsWith("[") && address.endsWith("]")) {
            address = address.substring(1, address.length() - 1);
        }
        var colons = address.chars().filter(c -> c == ':').count();
        // A single colon is a host:port pair, an IPv6 literal has at least two.
        if (address.isEmpty() || address.contains("/") || address.contains("@") || address.contains("[") || address.contains("]") || colons == 1 || address.chars().anyMatch(Character::isWhitespace)) {
            throw new IllegalArgumentException("proxy.address must be a host name or IP, without scheme or path, credentials, port or brackets around a host name. Set the port in proxy.port and credentials in proxy.username/proxy.password.");
        }
        return address;
    }

    // Bypasses the render cache: an oidcToken() token lives minutes while a task may run for hours.
    private String freshWebIdentityToken(RunContext runContext) {
        try {
            return runContext.render(this.getWebIdentityToken()).skipCache().as(String.class)
                .filter(value -> !value.isBlank())
                .orElseThrow(() -> new KestraRuntimeException(
                    "webIdentityToken rendered to an empty value while refreshing the STS session: check that the webIdentityToken expression, e.g. `oidcToken(...)`, returns a token on this instance."
                ));
        } catch (IllegalVariableEvaluationException e) {
            throw new KestraRuntimeException("Cannot render webIdentityToken while refreshing the STS session: " + e.getMessage(), e);
        }
    }
}
