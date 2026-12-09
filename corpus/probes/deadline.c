/* Absolute CLOCK_REALTIME deadlines: condition variable and semaphore waits. */
#include <pthread.h>
#include <semaphore.h>
#include <stdio.h>
#include <time.h>

int main(void)
{
    pthread_mutex_t m = PTHREAD_MUTEX_INITIALIZER;
    pthread_cond_t c = PTHREAD_COND_INITIALIZER;
    struct timespec deadline;
    sem_t s;
    int r1, r2;

    clock_gettime(CLOCK_REALTIME, &deadline);
    deadline.tv_nsec = 0;
    deadline.tv_sec += 1;

    pthread_mutex_lock(&m);
    r1 = pthread_cond_timedwait(&c, &m, &deadline);
    pthread_mutex_unlock(&m);

    sem_init(&s, 0, 0);
    r2 = sem_timedwait(&s, &deadline);
    sem_destroy(&s);
    printf("%d %d\n", r1, r2);
    return 0;
}
