// Copyright (c) 2012-2016 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include "random.h"
#include "scheduler.h"

#include "test/test_bitcoin.h"

#include <boost/bind/bind.hpp>
#include <boost/thread.hpp>
#include <boost/test/unit_test.hpp>

#include <atomic>
#include <chrono>
#include <future>

BOOST_AUTO_TEST_SUITE(scheduler_tests)

static void microTask(CScheduler& s, boost::mutex& mutex, int& counter, int delta, boost::chrono::system_clock::time_point rescheduleTime)
{
    {
        boost::unique_lock<boost::mutex> lock(mutex);
        counter += delta;
    }
    boost::chrono::system_clock::time_point noTime = boost::chrono::system_clock::time_point::min();
    if (rescheduleTime != noTime) {
        CScheduler* ps = &s;
        boost::mutex* pm = &mutex;
        int* pc = &counter;
        const int nextDelta = -delta + 1;
        CScheduler::Function f = [ps, pm, pc, nextDelta, noTime] { microTask(*ps, *pm, *pc, nextDelta, noTime); };
        s.schedule(f, rescheduleTime);
    }
}

static void MicroSleep(uint64_t n)
{
#if defined(HAVE_WORKING_BOOST_SLEEP_FOR)
    boost::this_thread::sleep_for(boost::chrono::microseconds(n));
#elif defined(HAVE_WORKING_BOOST_SLEEP)
    boost::this_thread::sleep(boost::posix_time::microseconds(n));
#else
    //should never get here
    #error missing boost sleep implementation
#endif
}

BOOST_AUTO_TEST_CASE(manythreads)
{
    // Stress test: hundreds of microsecond-scheduled tasks,
    // serviced by 10 threads.
    //
    // So... ten shared counters, which if all the tasks execute
    // properly will sum to the number of tasks done.
    // Each task adds or subtracts a random amount from one of the
    // counters, and then schedules another task 0-1000
    // microseconds in the future to subtract or add from
    // the counter -random_amount+1, so in the end the shared
    // counters should sum to the number of initial tasks performed.
    CScheduler microTasks;

    boost::mutex counterMutex[10];
    int counter[10] = { 0 };
    FastRandomContext rng(42);
    auto zeroToNine = [](FastRandomContext& rc) -> int { return rc.randrange(10); }; // [0, 9]
    auto randomMsec = [](FastRandomContext& rc) -> int { return -11 + rc.randrange(1012); }; // [-11, 1000]
    auto randomDelta = [](FastRandomContext& rc) -> int { return -1000 + rc.randrange(2001); }; // [-1000, 1000]

    boost::chrono::system_clock::time_point start = boost::chrono::system_clock::now();
    boost::chrono::system_clock::time_point now = start;
    boost::chrono::system_clock::time_point first, last;
    size_t nTasks = microTasks.getQueueInfo(first, last);
    BOOST_CHECK(nTasks == 0);

    for (int i = 0; i < 100; i++) {
        boost::chrono::system_clock::time_point t = now + boost::chrono::microseconds(randomMsec(rng));
        boost::chrono::system_clock::time_point tReschedule = now + boost::chrono::microseconds(500 + randomMsec(rng));
        int whichCounter = zeroToNine(rng);
        const int delta = randomDelta(rng);
        CScheduler* ps = &microTasks;
        boost::mutex* pm = &counterMutex[whichCounter];
        int* pc = &counter[whichCounter];
        CScheduler::Function f = [ps, pm, pc, delta, tReschedule] { microTask(*ps, *pm, *pc, delta, tReschedule); };
        microTasks.schedule(f, t);
    }
    nTasks = microTasks.getQueueInfo(first, last);
    BOOST_CHECK(nTasks == 100);
    BOOST_CHECK(first < last);
    BOOST_CHECK(last > now);

    // As soon as these are created they will start running and servicing the queue
    boost::thread_group microThreads;
    for (int i = 0; i < 5; i++)
        microThreads.create_thread(boost::bind(&CScheduler::serviceQueue, &microTasks));

    MicroSleep(600);
    now = boost::chrono::system_clock::now();

    // More threads and more tasks:
    for (int i = 0; i < 5; i++)
        microThreads.create_thread(boost::bind(&CScheduler::serviceQueue, &microTasks));
    for (int i = 0; i < 100; i++) {
        boost::chrono::system_clock::time_point t = now + boost::chrono::microseconds(randomMsec(rng));
        boost::chrono::system_clock::time_point tReschedule = now + boost::chrono::microseconds(500 + randomMsec(rng));
        int whichCounter = zeroToNine(rng);
        const int delta = randomDelta(rng);
        CScheduler* ps = &microTasks;
        boost::mutex* pm = &counterMutex[whichCounter];
        int* pc = &counter[whichCounter];
        CScheduler::Function f = [ps, pm, pc, delta, tReschedule] { microTask(*ps, *pm, *pc, delta, tReschedule); };
        microTasks.schedule(f, t);
    }

    // Drain the task queue then exit threads
    microTasks.stop(true);
    microThreads.join_all(); // ... wait until all the threads are done

    int counterSum = 0;
    for (int i = 0; i < 10; i++) {
        BOOST_CHECK(counter[i] != 0);
        counterSum += counter[i];
    }
    BOOST_CHECK_EQUAL(counterSum, 200);
}

BOOST_AUTO_TEST_CASE(idle_thread_runs_a_later_task)
{
    // A service thread started on an empty queue takes the idle branch (it
    // releases the lock while it adds entropy, then waits unless a task has
    // arrived), runs a task scheduled after it started, and stops.
    CScheduler scheduler;
    boost::thread service(boost::bind(&CScheduler::serviceQueue, &scheduler));
    // serviceQueue holds the scheduler's lock from counting itself until it
    // has found the queue empty, so once it is counted it is in the idle
    // branch, and the task below is scheduled only after that.
    // Both waits have a time limit, and the thread is stopped and joined before
    // a failed wait ends the case.
    const std::chrono::system_clock::time_point countedBy = std::chrono::system_clock::now() + std::chrono::seconds(60);
    while (!scheduler.AreThreadsServicingQueue() && std::chrono::system_clock::now() < countedBy) {
        boost::this_thread::yield();
    }
    const bool fCounted = scheduler.AreThreadsServicingQueue();
    std::promise<void> ran;
    bool fRan = false;
    if (fCounted) {
        std::future<void> future = ran.get_future();
        scheduler.schedule([&ran] { ran.set_value(); });
        fRan = future.wait_until(std::chrono::system_clock::now() + std::chrono::seconds(60)) == std::future_status::ready;
    }
    scheduler.stop();
    service.join();
    BOOST_REQUIRE_MESSAGE(fCounted, "the service thread was not counted within 60 s");
    BOOST_REQUIRE_MESSAGE(fRan, "the task did not run within 60 s");
    BOOST_CHECK(!scheduler.AreThreadsServicingQueue());
}

BOOST_AUTO_TEST_CASE(idle_thread_ends_when_interrupted)
{
    // A service thread on an empty queue waits for a task; the wait is a
    // boost interruption point, so interrupting the thread (as the node's
    // shutdown does with its thread group) ends it, and it is no longer
    // counted. Nothing before the wait is an interruption point, so
    // interrupting at once still ends the thread in the wait, after the idle
    // branch.
    CScheduler scheduler;
    boost::thread service(boost::bind(&CScheduler::serviceQueue, &scheduler));
    service.interrupt();
    service.join();
    BOOST_CHECK(!scheduler.AreThreadsServicingQueue());
}

BOOST_AUTO_TEST_CASE(schedule_every_repeats)
{
    // scheduleEvery runs the function at its interval again and again; after
    // stop() the next run is left in the queue. The wait has a time limit,
    // and the thread is stopped and joined before a failed wait ends the case.
    CScheduler scheduler;
    std::atomic<int> runs(0);
    std::promise<void> thirdRun;
    std::future<void> future = thirdRun.get_future();
    scheduler.scheduleEvery([&runs, &thirdRun] {
        if (++runs == 3) thirdRun.set_value();
    }, 10);
    boost::thread service([&scheduler] { scheduler.serviceQueue(); });
    const bool fRanThreeTimes = future.wait_until(std::chrono::system_clock::now() + std::chrono::seconds(60)) == std::future_status::ready;
    scheduler.stop();
    service.join();
    BOOST_REQUIRE_MESSAGE(fRanThreeTimes, "the function did not run three times within 60 s");
    BOOST_CHECK_GE(runs.load(), 3);
    boost::chrono::system_clock::time_point first, last;
    BOOST_CHECK_EQUAL(scheduler.getQueueInfo(first, last), 1U);
}

BOOST_AUTO_TEST_SUITE_END()
