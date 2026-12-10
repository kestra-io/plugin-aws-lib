package io.kestra.plugin.aws.shared;

import java.util.function.Supplier;

import software.amazon.awssdk.auth.credentials.AwsCredentials;
import software.amazon.awssdk.auth.credentials.AwsCredentialsProvider;
import software.amazon.awssdk.services.sts.StsClient;
import software.amazon.awssdk.services.sts.auth.StsWebIdentityTokenFileCredentialsProvider;
import software.amazon.awssdk.utils.SdkAutoCloseable;

/**
 * Web identity token file (EKS IRSA) credentials whose STS client is built on the first resolve, so tasks
 * that get their credentials elsewhere in the chain never allocate an HTTP client pool. Thread-safe.
 */
final class ProxiedWebIdentityCredentialsProvider implements AwsCredentialsProvider, SdkAutoCloseable {
    private final Supplier<StsClient> stsClientFactory;
    private StsClient stsClient;
    private StsWebIdentityTokenFileCredentialsProvider delegate;
    private boolean closed;

    ProxiedWebIdentityCredentialsProvider(final Supplier<StsClient> stsClientFactory) {
        this.stsClientFactory = stsClientFactory;
    }

    @Override
    public AwsCredentials resolveCredentials() {
        return delegate().resolveCredentials();
    }

    private synchronized StsWebIdentityTokenFileCredentialsProvider delegate() {
        if (closed) {
            throw new IllegalStateException("The credentials provider is closed.");
        }
        if (delegate == null) {
            stsClient = stsClientFactory.get();
            // Token file, role ARN and session name are read from the same settings the SDK default chain uses.
            delegate = StsWebIdentityTokenFileCredentialsProvider.builder().stsClient(stsClient).build();
        }
        return delegate;
    }

    boolean isBuilt() {
        synchronized (this) {
            return delegate != null || stsClient != null;
        }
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
