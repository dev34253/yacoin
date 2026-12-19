#include <cstdlib>

#include <boost/test/unit_test.hpp>

BOOST_AUTO_TEST_SUITE(planted_failure_tests)

BOOST_AUTO_TEST_CASE(fails_on_purpose)
{
    BOOST_CHECK_MESSAGE(std::getenv("YACOIN_PLANTED_FAILURE") == nullptr, "planted failure");
}

BOOST_AUTO_TEST_SUITE_END()
