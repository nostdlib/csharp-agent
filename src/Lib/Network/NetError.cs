namespace CSharpAgent
{
    internal enum NetError
    {
        Ok = 0,

        Closed,
        Timeout,
        TransportFailed,

        Malformed,
        TooLarge,
        Refused,
        Truncated,
        ResolveFailed
    }
}
