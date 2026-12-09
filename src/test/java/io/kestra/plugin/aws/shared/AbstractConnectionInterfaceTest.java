package io.kestra.plugin.aws.shared;

import java.net.Proxy;
import java.time.Duration;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;

import org.junit.jupiter.api.Test;

import io.kestra.core.exceptions.KestraRuntimeException;
import io.kestra.core.http.client.configurations.ProxyConfiguration;
import io.kestra.core.junit.annotations.KestraTest;
import io.kestra.core.models.property.Property;
import io.kestra.core.runners.RunContextFactory;
import io.kestra.core.serializers.JacksonMapper;

import jakarta.inject.Inject;
import lombok.NoArgsConstructor;
import lombok.experimental.SuperBuilder;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.*;
import static org.junit.jupiter.api.Assertions.assertThrows;

@KestraTest
class AbstractConnectionInterfaceTest {
    private static final String ROLE_ARN = "arn:aws:iam::123456789012:role/demo";

    @Inject
    private RunContextFactory runContextFactory;

    @SuperBuilder
    @NoArgsConstructor
    public static class TestConnection extends AbstractConnection {
    }

    @Test
    void awsClientConfig_shouldRenderTheTokenAgainOnEveryStsRequest() throws Exception {
        // Deserialized like a flow, so the property caches its rendered value unless skipCache() is used.
        var connection = JacksonMapper.ofJson().convertValue(
            Map.of("id", "test", "type", TestConnection.class.getName(), "stsRoleArn", ROLE_ARN, "webIdentityToken", "{{ uuid() }}"),
            TestConnection.class
        );

        var config = connection.awsClientConfig(runContextFactory.of());

        // Rendering is left to the supplier, so building a config does not mint a token.
        assertThat(config.webIdentityToken(), nullValue());
        var first = ConnectionUtils.webIdentityRequest(config, "session").webIdentityToken();
        var second = ConnectionUtils.webIdentityRequest(config, "session").webIdentityToken();
        assertThat(first, not(emptyOrNullString()));
        assertThat(second, not(emptyOrNullString()));
        assertThat(first, not(second));
    }

    @Test
    void awsClientConfig_shouldFailWhenTheTokenRendersBlank() throws Exception {
        var connection = TestConnection.builder()
            .id("test")
            .type(TestConnection.class.getName())
            .stsRoleArn(Property.ofValue(ROLE_ARN))
            .webIdentityToken(Property.ofExpression("{{ '  ' }}"))
            .build();

        var config = connection.awsClientConfig(runContextFactory.of());

        var exception = assertThrows(KestraRuntimeException.class, () -> ConnectionUtils.webIdentityRequest(config, "session"));
        assertThat(exception.getMessage(), containsString("oidcToken(...)"));
    }

    @Test
    void awsClientConfig_shouldHaveNoSupplierWithoutToken() throws Exception {
        var connection = TestConnection.builder()
            .id("test")
            .type(TestConnection.class.getName())
            .stsRoleArn(Property.ofValue(ROLE_ARN))
            .build();

        var config = connection.awsClientConfig(runContextFactory.of());

        assertThat(config.webIdentityTokenSupplier(), nullValue());
    }

    private TestConnection connectionWith(ProxyConfiguration proxy) {
        return TestConnection.builder().id("test").type(TestConnection.class.getName()).proxy(proxy).build();
    }

    private static ProxyConfiguration.ProxyConfigurationBuilder proxyBuilder() {
        return ProxyConfiguration.builder().type(Property.ofValue(Proxy.Type.HTTP));
    }

    @Test
    void awsClientConfig_shouldRenderTheProxy() throws Exception {
        var proxy = proxyBuilder()
            .address(Property.ofValue("proxy.example.com"))
            .port(Property.ofExpression("{{ 3128 }}"))
            .username(Property.ofValue("user"))
            .password(Property.ofValue("s3cr3t"))
            .build();

        var config = connectionWith(proxy).awsClientConfig(runContextFactory.of());

        assertThat(config.proxy().host(), is("proxy.example.com"));
        assertThat(config.proxy().port(), is(3128));
        assertThat(config.proxy().username(), is("user"));
        assertThat(config.proxy().password(), is("s3cr3t"));
    }

    @Test
    void awsClientConfig_shouldAcceptANullType() throws Exception {
        var proxy = ProxyConfiguration.builder().address(Property.ofValue("proxy")).port(Property.ofValue(8080)).build();
        // The core builder defaults the type to DIRECT, so clear it to mimic a flow that omits it on a custom object.
        var withoutType = ProxyConfiguration.builder().type(null).address(proxy.getAddress()).port(proxy.getPort()).build();

        assertThat(connectionWith(withoutType).awsClientConfig(runContextFactory.of()).proxy().host(), is("proxy"));
    }

    @Test
    void awsClientConfig_shouldHaveNoProxyWhenUnsetOrWithoutAddress() throws Exception {
        assertThat(connectionWith(null).awsClientConfig(runContextFactory.of()).proxy(), nullValue());
        assertThat(connectionWith(proxyBuilder().build()).awsClientConfig(runContextFactory.of()).proxy(), nullValue());
        assertThat(connectionWith(proxyBuilder().address(Property.ofValue("  ")).build()).awsClientConfig(runContextFactory.of()).proxy(), nullValue());
    }

    @Test
    void awsClientConfig_shouldSendNoCredentialsWithoutUsername() throws Exception {
        var proxy = proxyBuilder().address(Property.ofValue("proxy")).port(Property.ofValue(8080)).password(Property.ofValue("orphan")).build();

        var rendered = connectionWith(proxy).awsClientConfig(runContextFactory.of()).proxy();

        assertThat(rendered.username(), nullValue());
        assertThat(rendered.password(), nullValue());
    }

    @Test
    void awsClientConfig_shouldDefaultAnEmptyPasswordWhenOnlyUsernameIsSet() throws Exception {
        var proxy = proxyBuilder().address(Property.ofValue("proxy")).port(Property.ofValue(8080)).username(Property.ofValue("user")).build();

        assertThat(connectionWith(proxy).awsClientConfig(runContextFactory.of()).proxy().password(), is(""));
    }

    @Test
    void awsClientConfig_shouldRejectDirectTypeWithAnAddress() {
        var proxy = ProxyConfiguration.builder().type(Property.ofValue(Proxy.Type.DIRECT)).address(Property.ofValue("proxy")).port(Property.ofValue(8080)).build();

        var exception = assertThrows(IllegalArgumentException.class, () -> connectionWith(proxy).awsClientConfig(runContextFactory.of()));
        assertThat(exception.getMessage(), containsString("set proxy.type to HTTP"));
    }

    @Test
    void awsClientConfig_shouldRejectAnOmittedTypeBecauseTheCoreBuilderDefaultsToDirect() {
        var proxy = ProxyConfiguration.builder().address(Property.ofValue("proxy")).port(Property.ofValue(8080)).build();

        var exception = assertThrows(IllegalArgumentException.class, () -> connectionWith(proxy).awsClientConfig(runContextFactory.of()));
        assertThat(exception.getMessage(), containsString("proxy.type is DIRECT"));
    }

    @Test
    void awsClientConfig_shouldRejectSocks() {
        var proxy = ProxyConfiguration.builder().type(Property.ofValue(Proxy.Type.SOCKS)).address(Property.ofValue("proxy")).port(Property.ofValue(1080)).build();

        var exception = assertThrows(IllegalArgumentException.class, () -> connectionWith(proxy).awsClientConfig(runContextFactory.of()));
        assertThat(exception.getMessage(), containsString("proxy.type SOCKS is not supported"));
    }

    @Test
    void awsClientConfig_shouldRequireAPortWithAnAddress() {
        var proxy = proxyBuilder().address(Property.ofValue("proxy")).build();

        var exception = assertThrows(IllegalArgumentException.class, () -> connectionWith(proxy).awsClientConfig(runContextFactory.of()));
        assertThat(exception.getMessage(), containsString("proxy.port is required"));
    }

    @Test
    void toString_shouldNotLeakTheProxyPassword() throws Exception {
        var proxy = proxyBuilder().address(Property.ofValue("proxy")).port(Property.ofValue(8080)).username(Property.ofValue("user")).password(Property.ofValue("s3cr3t")).build();
        var connection = connectionWith(proxy);

        var config = connection.awsClientConfig(runContextFactory.of());

        assertThat(connection.toString(), not(containsString("s3cr3t")));
        assertThat(config.proxy().toString(), not(containsString("s3cr3t")));
        assertThat(config.toString(), not(containsString("s3cr3t")));
    }

    @Test
    void awsClientConfig_shouldKeepTheProxyAcrossCopiesAndOldConstructors() {
        var proxy = new AbstractConnection.AwsProxyConfig("proxy", 8080, "user", "pw");
        var base = new AbstractConnection.AwsClientConfig("a", "b", null, null, null, null, null, Duration.ofSeconds(900), "us-east-1", null, "token", null);

        assertThat(base.proxy(), nullValue());
        assertThat(new AbstractConnection.AwsClientConfig("a", "b", null, null, null, null, null, Duration.ofSeconds(900), "us-east-1", null, "token").proxy(), nullValue());
        assertThat(new AbstractConnection.AwsClientConfig("a", "b", null, null, null, null, null, Duration.ofSeconds(900), "us-east-1", null).proxy(), nullValue());

        var withProxy = base.withProxy(proxy);
        assertThat(withProxy.withStsRoleSessionDuration(Duration.ofHours(1)).proxy(), is(proxy));
        assertThat(withProxy.withStsRoleSessionDuration(Duration.ofHours(1)).webIdentityToken(), is("token"));
    }

    private AbstractConnection.AwsProxyConfig renderAddress(String address, int port) throws Exception {
        var proxy = proxyBuilder().address(Property.ofValue(address)).port(Property.ofValue(port)).build();
        return connectionWith(proxy).awsClientConfig(runContextFactory.of()).proxy();
    }

    @Test
    void awsClientConfig_shouldTrimTheProxyAddress() throws Exception {
        assertThat(renderAddress("  proxy.example.com  ", 3128).host(), is("proxy.example.com"));
    }

    @Test
    void awsClientConfig_shouldAcceptIpv6LiteralsWithOrWithoutBrackets() throws Exception {
        assertThat(renderAddress("::1", 3128).host(), is("::1"));
        assertThat(renderAddress("[::1]", 3128).host(), is("::1"));
    }

    @Test
    void awsClientConfig_shouldRejectASchemeOrPathInTheProxyAddress() {
        for (var address : new String[]{"http://proxy.example.com", "proxy.example.com/path", "proxy.example.com:3128", "[::1]:3128"}) {
            var exception = assertThrows(IllegalArgumentException.class, () -> renderAddress(address, 3128));
            assertThat(exception.getMessage(), containsString("proxy.address must be a host name or IP, without scheme or path"));
        }
    }

    @Test
    void awsClientConfig_shouldRejectCredentialsInTheProxyAddressWithoutEchoingThem() {
        for (var address : new String[]{"user:pass@proxy", "user@proxy", "http://user:secret@proxy"}) { // trufflehog:ignore
            var exception = assertThrows(IllegalArgumentException.class, () -> renderAddress(address, 3128));
            assertThat(exception.getMessage(), containsString("proxy.address must be a host name or IP, without scheme or path"));
            assertThat(exception.getMessage(), not(containsString("secret")));
            assertThat(exception.getMessage(), not(containsString("user:pass")));
            assertThat(exception.getMessage(), not(containsString("@")));
        }
    }

    @Test
    void awsClientConfig_shouldRejectAProxyInTheLinkLocalRange() {
        var exception = assertThrows(IllegalArgumentException.class, () -> renderAddress("169.254.169.254", 3128));

        assertThat(exception.getMessage(), containsString("proxy.address"));
    }

    @Test
    void awsClientConfig_shouldRejectAPortOutOfRange() {
        for (var port : new int[]{0, -1, 65536}) {
            var exception = assertThrows(IllegalArgumentException.class, () -> renderAddress("proxy", port));
            assertThat(exception.getMessage(), containsString("proxy.port must be between 1 and 65535"));
        }
    }

    @Test
    void awsClientConfigToString_shouldMaskSecretsWithoutCallingTheTokenSupplier() {
        var supplierCalls = new AtomicInteger();
        var config = new AbstractConnection.AwsClientConfig(
            "AKIA-ACCESS", "secret-key-value", "session-token-value", "arn:aws:iam::123456789012:role/demo", "ext-id", "session-name",
            "https://sts.example.com", Duration.ofSeconds(900), "eu-west-1", "https://s3.example.com", "web-identity-value",
            () -> {
                supplierCalls.incrementAndGet();
                throw new IllegalStateException("must not be called");
            },
            new AbstractConnection.AwsProxyConfig("proxy.example.com", 3128, "proxy-user", "proxy-password-value")
        );

        var rendered = config.toString();

        for (var secret : new String[]{"AKIA-ACCESS", "secret-key-value", "session-token-value", "web-identity-value", "proxy-password-value"}) {
            assertThat(rendered, not(containsString(secret)));
        }
        assertThat(rendered, containsString("eu-west-1"));
        assertThat(rendered, containsString("arn:aws:iam::123456789012:role/demo"));
        assertThat(rendered, containsString("proxy.example.com"));
        assertThat(rendered, containsString("accessKeyId=****"));
        assertThat(rendered, containsString("webIdentityTokenSupplier=set"));
        assertThat(supplierCalls.get(), is(0));
    }

    @Test
    void awsClientConfigToString_shouldShowNullForUnsetSecrets() {
        var config = new AbstractConnection.AwsClientConfig(null, null, null, null, null, null, null, Duration.ofSeconds(900), "us-east-1", null, null, null);

        assertThat(config.toString(), allOf(
            containsString("accessKeyId=null"), containsString("secretKeyId=null"), containsString("sessionToken=null"),
            containsString("webIdentityToken=null"), containsString("webIdentityTokenSupplier=null"), containsString("proxy=null")
        ));
    }
}
