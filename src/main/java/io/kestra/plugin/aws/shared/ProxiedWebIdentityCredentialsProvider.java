package io.kestra.plugin.aws.shared;

import java.util.function.Supplier;

import software.amazon.awssdk.auth.credentials.AwsCredentials;
import software.amazon.awssdk.auth.credentials.AwsCredentialsProvider;
import software.amazon.awssdk.services.sts.StsClient;
import software.amazon.awssdk.services.sts.auth.StsWebIdentityTokenFileCredentialsProvider;
import software.amazon.awssdk.utils.SdkAutoCloseable;

/**
 * Web identity token file (EKS IRSA) credentials whose STS client is built on the first resolve, so tasks
 * that get their credentials elsewhere in the chain never allocate an HTTP client pool. Thread-safe, locks only on the first build.
 */
final class ProxiedWebIdentityCredentialsProvider implements AwsCredentialsProvider, SdkAutoCloseable {
    private final Supplier<StsClient> stsClientFactory;
    private volatile StsWebIdentityTokenFileCredentialsProvider delegate;
    private volatile boolean closed;
    private StsClient stsClient;

    ProxiedWebIdentityCredentialsProvider(final Supplier<StsClient> stsClientFactory) {
        this.stsClientFactory = stsClientFactory;
    }

    @Override
    public AwsCredentials resolveCredentials() {
        var current = delegate;
        if (closed) {
            throw closedException();
        }
        return (current != null ? current : build()).resolveCredentials();
    }

    private synchronized StsWebIdentityTokenFileCredentialsProvider build() {
        if (closed) {
            throw closedException();
        }
        if (delegate == null) {
            stsClient = stsClientFactory.get();
            // Token file, role ARN and session name are read from the same settings the SDK default chain uses.
            delegate = StsWebIdentityTokenFileCredentialsProvider.builder().stsClient(stsClient).build();
        }
        return delegate;
    }

    private static IllegalStateException closedException() {
        return new IllegalStateException("The credentials provider is closed.");
    }

    @Override
    public synchronized void close() {
        if (closed) {
            return;
        }
        closed = true;
        try {
            if (delegate != null) {
                delegate.close();
            }
        } finally {
            if (stsClient != null) {
                stsClient.close();
            }
        }
    }

    @Override
    public String toString() {
        return "ProxiedWebIdentityCredentialsProvider()";
    }
}
