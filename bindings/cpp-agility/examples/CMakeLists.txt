set(KMIPKIT_AGILITY_CPP_EXAMPLES policy store central policy_check policy_rotate policy_migrate)

foreach(example ${KMIPKIT_AGILITY_CPP_EXAMPLES})
    add_executable(agility_example_${example} ${example}.cpp)
    target_link_libraries(agility_example_${example} PRIVATE kmipkit::agility_cpp)
    kmipkit_agility_warnings(agility_example_${example})
endforeach()
