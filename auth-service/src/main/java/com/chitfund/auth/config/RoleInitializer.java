package com.chitfund.auth.config;

import com.chitfund.auth.entity.Role;
import com.chitfund.auth.repository.RoleRepository;

import org.springframework.boot.CommandLineRunner;
import org.springframework.stereotype.Component;

import java.util.List;

@Component
public class RoleInitializer implements CommandLineRunner {

    private final RoleRepository roleRepository;

    public RoleInitializer(RoleRepository roleRepository) {
        this.roleRepository = roleRepository;
    }

    @Override
    public void run(String... args) {

        List<String> roles = List.of(
                "CUSTOMER",
                "KYC_OFFICER",
                "CHIT_MANAGER",
                "AUCTION_OFFICER",
                "FINANCE_OFFICER",
                "APPROVER",
                "ADMIN"
        );

        for (String roleName : roles) {

            if (roleRepository.findByName(roleName).isEmpty()) {

                Role role = new Role();
                role.setName(roleName);

                roleRepository.save(role);
            }
        }
    }
}