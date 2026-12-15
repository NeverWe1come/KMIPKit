package io.github.kmipkit.agility;

/**
 * What a check found of one recipe.
 *
 * @param recipe the recipe's name
 * @param can whether the KMS can make its key
 * @param why why, in words
 */
public record RecipeCheck(String recipe, Capability can, String why) {}
