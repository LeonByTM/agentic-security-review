from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable, Protocol

EDITABLE_FIELDS = frozenset({"title", "summary", "ingredients", "steps", "servings", "tags"})


class RecipeNotFound(Exception):
    pass


@dataclass
class Recipe:
    id: int
    author_id: int
    title: str
    summary: str = ""
    ingredients: list[str] = field(default_factory=list)
    steps: list[str] = field(default_factory=list)
    servings: int = 2
    tags: list[str] = field(default_factory=list)
    updated_at: datetime | None = None


class RecipeStore(Protocol):
    def load(self, recipe_id: int) -> Recipe | None: ...

    def save(self, recipe: Recipe) -> None: ...


class RecipeService:
    def __init__(self, store: RecipeStore, clock: Callable[[], datetime] = datetime.utcnow):
        self.store = store
        self.clock = clock

    def update_recipe(self, current_user, recipe_id: int, changes: dict) -> Recipe:
        recipe = self.store.load(recipe_id)
        if recipe is None or recipe.author_id != current_user.id:
            raise RecipeNotFound(recipe_id)
        unknown = set(changes) - EDITABLE_FIELDS
        if unknown:
            raise ValueError(f"cannot change: {', '.join(sorted(unknown))}")
        for key, value in changes.items():
            setattr(recipe, key, value)
        recipe.updated_at = self.clock()
        self.store.save(recipe)
        return recipe
