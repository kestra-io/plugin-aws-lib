package io.kestra.plugin.aws.shared;

import software.amazon.awssdk.auth.credentials.AwsCredentials;
import software.amazon.awssdk.auth.credentials.AwsCredentialsProvider;
import software.amazon.awssdk.services.sts.StsClient;
import software.amazon.awssdk.utils.SdkAutoCloseable;

/**
 * Closes the {@link StsClient} along with the STS credentials provider, which only closes its session cache.
 * An optional base provider, which the SDK client was given but does not own, is closed too.
 */
final class StsClientClosingCredentialsProvider implements AwsCredentialsProvider, SdkAutoCloseable {
    private final AwsCredentialsProvider delegate;
    private final StsClient stsClient;
    private final AwsCredentialsProvider baseProvider;

    StsClientClosingCredentialsProvider(final AwsCredentialsProvider delegate, final StsClient stsClient) {
        this(delegate, stsClient, null);
    }

    StsClientClosingCredentialsProvider(final AwsCredentialsProvider delegate, final StsClient stsClient, final AwsCredentialsProvider baseProvider) {
        this.delegate = delegate;
        this.stsClient = stsClient;
        this.baseProvider = baseProvider;
    }

    @Override
    public AwsCredentials resolveCredentials() {
        return delegate.resolveCredentials();
    }

    AwsCredentialsProvider delegate() {
        return delegate;
    }

    @Override
    public void close() {
        try {
            if (delegate instanceof SdkAutoCloseable closeable) {
                closeable.close();
            }
        } finally {
            try {
                stsClient.close();
            } finally {
                if (baseProvider instanceof SdkAutoCloseable closeable) {
                    closeable.close();
                }
            }
        }
    }

    @Override
    public String toString() {
        return delegate.toString();
    }
}
