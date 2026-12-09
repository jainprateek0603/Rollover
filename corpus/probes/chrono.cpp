// Reads the wall clock through std::chrono::system_clock.
#include <chrono>
#include <cstdio>

int main()
{
    auto now = std::chrono::system_clock::now();
    auto secs = std::chrono::duration_cast<std::chrono::seconds>(now.time_since_epoch());
    std::printf("%lld\n", static_cast<long long>(secs.count()));
    return 0;
}
